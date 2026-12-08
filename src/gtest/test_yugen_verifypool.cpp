// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

// The persistent verifier pool of yugen_checktransfer "proofs" (src/yugen/verifypool.cpp), against a fake
// `yugen-leafverify serve`: one READY line, then one answer line per request line.

#include <gtest/gtest.h>
#include "fs.h"
#include "util/system.h"
#include "util/time.h"
#include "yugen/verifypool.h"

#include <cstdlib>
#include <fstream>
#include <iostream>
#include <sstream>
#include <future>
#include <signal.h>

namespace {

struct FakeServe {
    fs::path dir;
    FakeServe()
    {
        signal(SIGPIPE, SIG_IGN);   // as the node (init.cpp)
        dir = fs::temp_directory_path() / fs::unique_path();
        fs::create_directories(dir);
        fs::path helper = dir / "fake-serve";
        {
            std::ofstream o(helper.string());
            o << "#!/bin/sh\n"
                 "[ \"$1\" = serve ] || exit 2\n"
                 "echo $$ >> \"" << (dir / "starts").string() << "\"\n"
                 "echo READY\n"
                 "while IFS= read -r l; do\n"
                 "  case \"$l\" in\n"
                 "  *bad*) echo 'REJECT proof A: MerkleRootMismatch' ;;\n"
                 "  *die*) exit 1 ;;\n"
                 "  *slow*) sleep 1; echo ACCEPT ;;\n"
                 "  *odd*) echo 'FAIL public inputs' ;;\n"
                 "  *) echo ACCEPT ;;\n"
                 "  esac\n"
                 "done\n";
        }
        fs::permissions(helper, fs::owner_all);
        mapArgs["-yugenverifier"] = helper.string();
    }
    ~FakeServe()
    {
        mapArgs.erase("-yugenverifier");
        mapArgs.erase("-yugencheckworkers");
        boost::system::error_code ec;
        fs::remove_all(dir, ec);
    }
    int Starts()
    {
        std::ifstream i((dir / "starts").string());
        int n = 0;
        std::string l;
        while (std::getline(i, l)) n++;
        return n;
    }
};

} // namespace

TEST(YugenVerifyPool, AnswersAndRestarts)
{
    FakeServe f;
    mapArgs["-yugencheckworkers"] = "1";
    auto a = yugen::PoolVerify("{\"x\":\"good\"}", 10);
    EXPECT_EQ(a.kind, yugen::PoolAnswer::OK);
    EXPECT_EQ(a.line, "ACCEPT");
    a = yugen::PoolVerify("{\"x\":\"bad\"}", 10);
    EXPECT_EQ(a.kind, yugen::PoolAnswer::REJECT);
    EXPECT_EQ(a.line, "REJECT proof A: MerkleRootMismatch");
    a = yugen::PoolVerify("{\"x\":\"odd\"}", 10);
    EXPECT_EQ(a.kind, yugen::PoolAnswer::FAIL);   // a FAIL line is never a verdict
    EXPECT_EQ(f.Starts(), 1);                     // one process, setups kept
    a = yugen::PoolVerify("{\"x\":\"die\"}", 10);
    EXPECT_EQ(a.kind, yugen::PoolAnswer::FAIL);   // the worker died: a failure, never a reject
    a = yugen::PoolVerify("{\"x\":\"good\"}", 10);
    EXPECT_EQ(a.kind, yugen::PoolAnswer::OK);     // restarted on its next use
    EXPECT_EQ(f.Starts(), 2);
}

TEST(YugenVerifyPool, BusyAndParallel)
{
    FakeServe f;
    mapArgs["-yugencheckworkers"] = "0";
    EXPECT_EQ(yugen::PoolVerify("{}", 10).kind, yugen::PoolAnswer::BUSY);
    mapArgs["-yugencheckworkers"] = "2";
    // Warm both workers.
    auto w1 = std::async(std::launch::async, [] { return yugen::PoolVerify("{\"x\":\"slow\"}", 10).kind; });
    auto w2 = std::async(std::launch::async, [] { return yugen::PoolVerify("{\"x\":\"slow\"}", 10).kind; });
    EXPECT_EQ(w1.get(), yugen::PoolAnswer::OK);
    EXPECT_EQ(w2.get(), yugen::PoolAnswer::OK);
    // Two slow checks run at once on two workers; a third meanwhile is busy.
    const int64_t t0 = GetTimeMillis();
    auto s1 = std::async(std::launch::async, [] { return yugen::PoolVerify("{\"x\":\"slow\"}", 10).kind; });
    auto s2 = std::async(std::launch::async, [] { return yugen::PoolVerify("{\"x\":\"slow\"}", 10).kind; });
    MilliSleep(300);
    EXPECT_EQ(yugen::PoolVerify("{\"x\":\"good\"}", 10).kind, yugen::PoolAnswer::BUSY);
    EXPECT_EQ(s1.get(), yugen::PoolAnswer::OK);
    EXPECT_EQ(s2.get(), yugen::PoolAnswer::OK);
    EXPECT_LT(GetTimeMillis() - t0, 1900);
    // A timeout kills the worker: a failure.
    EXPECT_EQ(yugen::PoolVerify("{\"x\":\"slow\"}", 0).kind, yugen::PoolAnswer::FAIL);
}

// The real helper, when given: YUGEN_LEAFVERIFY (a yugen-leafverify with `serve`) and YUGEN_POOL_ACCEPT /
// YUGEN_POOL_REJECT (one-shot `verify` request files it accepts / rejects). Skipped otherwise.
TEST(YugenVerifyPool, RealHelper)
{
    const char* h = std::getenv("YUGEN_LEAFVERIFY");
    const char* ok = std::getenv("YUGEN_POOL_ACCEPT");
    const char* bad = std::getenv("YUGEN_POOL_REJECT");
    if (!h || !ok || !bad) GTEST_SKIP() << "YUGEN_LEAFVERIFY, YUGEN_POOL_ACCEPT, YUGEN_POOL_REJECT not set";
    auto slurp = [](const char* p) { std::ifstream i(p); std::stringstream s; s << i.rdbuf(); return s.str(); };
    mapArgs["-yugenverifier"] = h;
    mapArgs["-yugencheckworkers"] = "1";
    auto a = yugen::PoolVerify(slurp(ok), 120);
    EXPECT_EQ(a.kind, yugen::PoolAnswer::OK) << a.line;
    const int64_t t0 = GetTimeMillis();
    a = yugen::PoolVerify(slurp(ok), 120);
    EXPECT_EQ(a.kind, yugen::PoolAnswer::OK) << a.line;
    std::cout << "warm pool check: " << GetTimeMillis() - t0 << " ms" << std::endl;
    a = yugen::PoolVerify(slurp(bad), 120);
    EXPECT_EQ(a.kind, yugen::PoolAnswer::REJECT) << a.line;
    mapArgs.erase("-yugenverifier");
    mapArgs.erase("-yugencheckworkers");
}
