# ycash6 build on the cloud machine (4 cores, no tracked file changed)

    apt-get update; apt-get install -y libxml2 build-essential pkg-config libc6-dev m4 g++-multilib autoconf libtool ncurses-dev unzip git python3 python3-zmq zlib1g-dev curl bsdmainutils automake
    BUILD_STAGE=depends ./zcutil/build.sh -j4 boost_download_path=https://downloads.sourceforge.net/project/boost/boost/1.91.0 libsodium_download_path=https://github.com/jedisct1/libsodium/releases/download/1.0.20-RELEASE native_clang_dependencies= "native_packages=native_clang native_ccache native_cmake native_fmt native_rust native_cxxbridge native_xxhash native_zstd native_b2"
    ./zcutil/build.sh -j4   (same make variables again)

About 45 minutes to binaries. Unit tests: src/test/test_bitcoin, src/test/test_pq_hooks. Functional tests (qa/rpc-tests): a python3.11 venv
with qa/yellowback-ci-requirements.txt and a file pyblake2.py holding `from hashlib import blake2b, blake2s`; the first run mines qa/cache
(allow 5 minutes). Sprout gtests cannot run (no sprout-groth16.params). Start long builds in the background and keep working; push before
you wait.
