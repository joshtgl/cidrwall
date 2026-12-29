{
  lib,
  stdenv,
  craneLib,
  rust-bin,
  fetchurl,
  zstd,
  pkg-config,
  libmnl,
  libnftnl,
  jq,
}:

let
  manifest = lib.importTOML ../Cargo.toml;

  # Aya builds the eBPF objects with `-Z build-std=core`, which needs a nightly
  # toolchain with rust-src. Pinned by ../ebpf-toolchain, shared with build.rs; bump
  # together with bpf-linker when the LLVM major version changes.
  toolchain =
    rust-bin.nightly.${lib.removePrefix "nightly-" (lib.trim (builtins.readFile ../ebpf-toolchain))}.minimal.override
    {
      extensions = [ "rust-src" ];
    };

  bpf-linker = stdenv.mkDerivation rec {
    pname = "bpf-linker";
    version = "0.13.0";
    src = fetchurl {
      url = "https://github.com/aya-rs/bpf-linker/releases/download/v${version}/bpf-linker-x86_64-unknown-linux-musl.tar.zst";
      sha256 = "0e9b2b30f68898177f1cb6f0ecbfa909a82479473a49a0ef66529fd088e3e410";
    };
    nativeBuildInputs = [ zstd ];
    sourceRoot = ".";
    unpackCmd = "zstd -dc $curSrc | tar -x";
    installPhase = "install -Dm755 bpf-linker $out/bin/bpf-linker";
    meta.platforms = [ "x86_64-linux" ];
  };

  craneLib' = craneLib.overrideToolchain toolchain;

  sources = lib.fileset.unions [
    ../Cargo.toml
    ../Cargo.lock
    ../build.rs
    ../ebpf-toolchain
    ../src
    ../config
    ../cidrwall-common
    ../cidrwall-ebpf
  ];
  src = lib.fileset.toSource {
    root = ../.;
    fileset = sources;
  };

  commonArgs = {
    inherit src;
    pname = manifest.package.name;
    inherit (manifest.package) version;
    strictDeps = true;

    # The workspace lock plus the standard library lock, so build-std=core works offline.
    cargoVendorDir = craneLib'.vendorMultipleCargoDeps {
      inherit (craneLib'.findCargoFiles src) cargoConfigs;
      cargoLockList = [
        ../Cargo.lock
        "${toolchain}/lib/rustlib/src/rust/library/Cargo.lock"
      ];
    };

    nativeBuildInputs = [
      pkg-config
      bpf-linker
    ];
    buildInputs = [
      libmnl
      libnftnl
    ];
  };

  # The root-only test binaries, for ./tests to run inside a VM.
  testBinaries = craneLib'.mkCargoDerivation (
    commonArgs
    // {
      pname = "cidrwall-test-binaries";
      src = lib.fileset.toSource {
        root = ../.;
        fileset = lib.fileset.union sources ../tests;
      };
      cargoArtifacts = null;
      doInstallCargoArtifacts = false;
      nativeBuildInputs = commonArgs.nativeBuildInputs ++ [ jq ];
      buildPhaseCargoCommand = ''
        cargo test --locked --no-run --test ebpf --test netns \
          --message-format json-render-diagnostics > tests.json
      '';
      installPhaseCommand = ''
        jq -r 'select(.executable != null and .target.kind == ["test"]) | "\(.target.name) \(.executable)"' \
          tests.json | while read -r name path; do
          install -Dm755 "$path" "$out/bin/cidrwall-test-$name"
        done
        test -x $out/bin/cidrwall-test-ebpf -a -x $out/bin/cidrwall-test-netns
      '';
    }
  );
in
craneLib'.buildPackage (
  commonArgs
  // {
    # Dependency-only builds stub out build.rs, which would drop the embedded eBPF objects.
    cargoArtifacts = null;
    cargoExtraArgs = "--locked --package cidrwall";

    passthru = { inherit toolchain bpf-linker testBinaries; };

    postInstall = ''
      install -Dm644 config/cidrwall.toml $out/share/cidrwall/cidrwall.toml
    '';

    meta = {
      inherit (manifest.package) description;
      license = with lib.licenses; [
        mit
        asl20
      ];
      mainProgram = "cidrwall";
      platforms = [ "x86_64-linux" ];
    };
  }
)
