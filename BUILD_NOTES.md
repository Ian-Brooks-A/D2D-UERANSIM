# UERANSIM Build Notes (Local)

This repo is a multi-target CMake project. The typical workflow is:

- Configure once into a build directory
- Incrementally rebuild specific targets
- Run small gate tests via scripts

## Build Dirs

- `build/` : legacy Makefile generator (works)
- `build-ninja/` : Ninja + ccache (faster incremental builds)

## One-Time Setup (Ninja + ccache)

```bash
sudo apt-get update
sudo apt-get install -y ninja-build ccache

cd ~/d2d/UERANSIM
mkdir -p build-ninja
cd build-ninja
cmake -G Ninja \
  -DCMAKE_CXX_COMPILER_LAUNCHER=ccache \
  -DCMAKE_C_COMPILER_LAUNCHER=ccache \
  -DCMAKE_EXPORT_COMPILE_COMMANDS=ON \
  ..
```

- `build-ninja/compile_commands.json` is generated for `clangd`/IDE indexing.

## Common Commands

Build a single target:

```bash
cd ~/d2d/UERANSIM/build-ninja
ninja nas-prose-test
```

Run the fast gate suite:

```bash
cd ~/d2d/UERANSIM
./test_all_fast.sh
```

Verify the ProSe CP relay fast gate (captures a log + greps for common failure signatures):

```bash
cd ~/d2d/UERANSIM
./verify_cp_relay_fast.sh
```

Failure signatures this wrapper treats as a hard fail (grep):

- `[(fatal|error)]` in logs (e.g. `[prose] [error] ...`)
- `FAIL`
- `ASSERT`, `Assertion`, `assertion failed`
- `Segmentation fault`, `core dumped`
- Sanitizers: `AddressSanitizer`, `UndefinedBehaviorSanitizer`, `LeakSanitizer`
- C++ runtime aborts: `terminate called`, `std::bad_alloc`, `std::exception`

Inspect ccache statistics:

```bash
ccache -s
```

## Notes

- First build is always slower (lots of ASN.1 generated C files).
- After the first build, `ccache` + Ninja makes incremental rebuilds much faster.
