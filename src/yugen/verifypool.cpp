// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

#include "yugen/verifypool.h"
#include "yugen/spawn.h"

#include "util/system.h"
#include "util/time.h"

#include <algorithm>
#include <cerrno>
#include <memory>
#include <mutex>
#include <vector>

#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <sys/wait.h>
#include <unistd.h>

namespace yugen {

namespace {

struct Worker {
    pid_t pid{-1};
    int in{-1};          // the worker's stdin (we write)
    int out{-1};         // the worker's stdout (we read)
    std::string buf;     // bytes read past the last answer line
    bool busy{false};

    void Kill()
    {
        if (in >= 0) close(in);
        if (out >= 0) close(out);
        if (pid > 0) {
            kill(-pid, SIGKILL);
            int status = 0;
            while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
        }
        pid = -1; in = out = -1; buf.clear();
    }

    // One line from the worker by `deadline` (ms); false on EOF, error or timeout.
    bool ReadLine(int64_t deadline, std::string& line)
    {
        char tmp[65536];
        for (;;) {
            size_t nl = buf.find('\n');
            if (nl != std::string::npos) { line = buf.substr(0, nl); buf.erase(0, nl + 1); return true; }
            if (buf.size() > (1 << 20)) return false;   // no answer line is this long
            int64_t left = deadline - GetTimeMillis();
            if (left <= 0) return false;
            struct pollfd p{out, POLLIN, 0};
            int n = poll(&p, 1, (int)std::min<int64_t>(left, 1000));
            if (n < 0 && errno == EINTR) continue;
            if (n < 0) return false;
            if (n == 0) continue;
            ssize_t k = read(out, tmp, sizeof(tmp));
            if (k < 0 && errno == EINTR) continue;
            if (k <= 0) return false;
            buf.append(tmp, k);
        }
    }

    bool WriteAll(const std::string& s)
    {
        size_t off = 0;
        while (off < s.size()) {
            ssize_t k = write(in, s.data() + off, s.size() - off);
            if (k < 0 && errno == EINTR) continue;
            if (k <= 0) return false;   // SIGPIPE is ignored by the node (init.cpp)
            off += k;
        }
        return true;
    }

    // Starts `<helper> serve` and waits for its READY (the setups) for up to `timeout` seconds.
    bool Start(int64_t timeout, std::string& err)
    {
        const std::string helper = GetArg("-yugenverifier", "yugen-leafverify");
        std::vector<std::string> argv{helper, "serve"};
        std::vector<char*> cargv;
        for (auto& a : argv) cargv.push_back(const_cast<char*>(a.c_str()));
        cargv.push_back(nullptr);
        const long maxfd = OpenFdLimit();
        int i[2], o[2];
        {
            std::lock_guard<std::mutex> sg(SpawnMutex());
            if (!PipeCloexec(i)) { err = "pipe failed"; return false; }
            if (!PipeCloexec(o)) { close(i[0]); close(i[1]); err = "pipe failed"; return false; }
            pid = fork();
        }
        if (pid < 0) { close(i[0]); close(i[1]); close(o[0]); close(o[1]); pid = -1; err = "fork failed"; return false; }
        if (pid == 0) {
            setpgid(0, 0);
            dup2(i[0], 0);
            dup2(o[1], 1);
            int devnull = open("/dev/null", O_WRONLY);
            if (devnull >= 0) dup2(devnull, 2);
            CloseFdsFrom(3, maxfd);
            execve(cargv[0], cargv.data(), environ);
            _exit(127);
        }
        close(i[0]);
        close(o[1]);
        in = i[1];
        out = o[0];
        std::string line;
        if (!ReadLine(GetTimeMillis() + 1000 * timeout, line) || line != "READY") {
            err = "no READY (" + line.substr(0, 80) + ")";
            Kill();
            return false;
        }
        return true;
    }
};

std::mutex g_poolMutex;
std::vector<std::unique_ptr<Worker>> g_workers;

} // namespace

int PoolWorkers()
{
    return (int)std::max<int64_t>(0, std::min<int64_t>(64, GetArg("-yugencheckworkers", DEFAULT_CHECK_WORKERS)));
}

PoolAnswer PoolVerify(const std::string& doc, int64_t timeoutSeconds)
{
    PoolAnswer r;
    Worker* w = nullptr;
    {
        std::lock_guard<std::mutex> g(g_poolMutex);
        const size_t n = (size_t)PoolWorkers();
        while (g_workers.size() < n) g_workers.emplace_back(new Worker());
        for (size_t k = 0; k < n; k++)
            if (!g_workers[k]->busy) { w = g_workers[k].get(); w->busy = true; break; }
    }
    if (!w) { r.kind = PoolAnswer::BUSY; r.line = "busy"; return r; }
    struct Release { Worker* w; ~Release() { std::lock_guard<std::mutex> g(g_poolMutex); w->busy = false; } } release{w};
    std::string err;
    if (w->pid < 0 && !w->Start(std::max<int64_t>(timeoutSeconds, 60), err)) {
        r.line = "helper not run: serve: " + err;
        return r;
    }
    std::string line;
    if (!w->WriteAll("{\"cmd\":\"verify\",\"req\":" + doc + "}\n") ||
        !w->ReadLine(GetTimeMillis() + 1000 * timeoutSeconds, line)) {
        w->Kill();
        r.line = "serve: no answer";
        return r;
    }
    if (line == "ACCEPT") r.kind = PoolAnswer::OK;
    else if (line.rfind("REJECT ", 0) == 0) r.kind = PoolAnswer::REJECT;
    else r.kind = PoolAnswer::FAIL;
    r.line = line;
    return r;
}

} // namespace yugen
