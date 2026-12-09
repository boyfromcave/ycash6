// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

#include "yugen/verifypool.h"
#include "yugen/spawn.h"

#include "util/system.h"
#include "util/time.h"

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <condition_variable>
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

    // Starts `<helper> serve [extra...]` and waits for its READY (the setups) for up to `timeout` seconds.
    bool Start(int64_t timeout, std::string& err, const std::vector<std::string>& extra = {})
    {
        const std::string helper = GetArg("-yugenverifier", "yugen-leafverify");
        std::vector<std::string> argv{helper, "serve"};
        argv.insert(argv.end(), extra.begin(), extra.end());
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

// The bundle workers (`serve --bplan <plan>`): their own set, since each holds the System B root
// verifier (~9.6 GB), and a caller waits for one instead of being told "busy".
std::mutex g_bundleMutex;
std::condition_variable g_bundleFree;
std::vector<std::unique_ptr<Worker>> g_bundleWorkers;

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

int BundleWorkers()
{
    return (int)std::max<int64_t>(0, std::min<int64_t>(8, GetArg("-yugenbundleworkers", DEFAULT_BUNDLE_WORKERS)));
}

PoolAnswer PoolBundle(const std::string& doc, int64_t timeoutSeconds)
{
    PoolAnswer r;
    const int64_t deadline = GetTimeMillis() + 1000 * std::max<int64_t>(timeoutSeconds, 0);
    Worker* w = nullptr;
    {
        std::unique_lock<std::mutex> g(g_bundleMutex);
        for (;;) {
            const size_t n = (size_t)BundleWorkers();
            while (g_bundleWorkers.size() < n) g_bundleWorkers.emplace_back(new Worker());
            for (size_t k = 0; k < n && !w; k++)
                if (!g_bundleWorkers[k]->busy) { w = g_bundleWorkers[k].get(); w->busy = true; }
            if (w || n == 0) break;
            const int64_t left = deadline - GetTimeMillis();
            if (left <= 0) break;
            g_bundleFree.wait_for(g, std::chrono::milliseconds(std::min<int64_t>(left, 1000)));
        }
    }
    if (!w) {
        r.line = "helper not run: no bundle worker free";
        r.fault = PoolAnswer::NOT_RUN;
        return r;
    }
    struct Release {
        Worker* w;
        ~Release() { { std::lock_guard<std::mutex> g(g_bundleMutex); w->busy = false; } g_bundleFree.notify_one(); }
    } release{w};
    std::string err;
    // A cold worker loads its plan (~14 s) within the check's own timeout, as the one-shot helper does.
    if (w->pid < 0 && !w->Start(std::max<int64_t>(timeoutSeconds, 1), err, {"--bplan", GetArg("-yugenbplan", "")})) {
        r.line = "helper not run: serve --bplan: " + err;
        r.fault = PoolAnswer::NOT_RUN;
        return r;
    }
    std::string line;
    if (!w->WriteAll("{\"cmd\":\"bundle\",\"req\":" + doc + "}\n")) {
        w->Kill();
        r.line = "helper not run: serve: write failed";
        r.fault = PoolAnswer::NOT_RUN;
        return r;
    }
    // The check's own time starts once it holds a ready worker (waiting for one is bounded above).
    const int64_t checkDeadline = GetTimeMillis() + 1000 * std::max<int64_t>(timeoutSeconds, 0);
    if (!w->ReadLine(checkDeadline, line)) {
        // Timed out, died or answered out of protocol: killed, restarted on its next use. A failure.
        const bool timedOut = GetTimeMillis() >= checkDeadline;
        w->Kill();
        r.line = timedOut ? "timeout" : "serve: no answer";
        r.fault = timedOut ? PoolAnswer::TIMEOUT : PoolAnswer::NONE;
        return r;
    }
    // The answer is the one-shot `bundle` output line: ACCEPT <json>, REJECT <json>, or a failure.
    if (line.rfind("ACCEPT ", 0) == 0) r.kind = PoolAnswer::OK;
    else if (line.rfind("REJECT ", 0) == 0) r.kind = PoolAnswer::REJECT;
    else r.kind = PoolAnswer::FAIL;
    r.line = line;
    return r;
}

} // namespace yugen
