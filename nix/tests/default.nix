# VM tests: an attacker (listed), a peer (unlisted) and a router running cidrwall in front of a
# LAN client. Each scenario is its own check, so they build in parallel and fail on their own.
{
  pkgs,
  lib,
  module,
  # Test binaries from ../package.nix, run inside a VM by the `privileged` scenario.
  testBinaries,
  # The latest release, for the `upgrade` scenario.
  released,
}:

let
  probe = pkgs.writeShellScriptBin "probe" ''
    exec ${pkgs.python3Minimal}/bin/python3 ${./probe.py} "$@"
  '';

  address = v4: v6: {
    ipv4.addresses = [
      {
        address = v4;
        prefixLength = 24;
      }
    ];
    ipv6.addresses = [
      {
        address = v6;
        prefixLength = 64;
      }
    ];
  };

  common = {
    imports = [ module ];
    networking = {
      useDHCP = false;
      firewall.enable = lib.mkDefault false;
      # Fixed addresses below; the test driver's own would only confuse source selection.
      interfaces.eth0.useDHCP = false;
    };
    environment.systemPackages = [ probe ];
    systemd.services.echo = {
      wantedBy = [ "multi-user.target" ];
      after = [ "network.target" ];
      serviceConfig.ExecStart = "${lib.getExe probe} serve 7000";
    };
    virtualisation.memorySize = lib.mkDefault 768;
  };

  # A host on the WAN segment that routes to the LAN through the router.
  outside = v4: v6: {
    imports = [ common ];
    virtualisation.vlans = [ 1 ];
    networking.interfaces.eth1 = lib.mkForce (
      address v4 v6
      // {
        ipv4 = (address v4 v6).ipv4 // {
          routes = [
            {
              address = "10.0.0.0";
              prefixLength = 24;
              via = "192.0.2.1";
            }
          ];
        };
        ipv6 = (address v4 v6).ipv6 // {
          routes = [
            {
              address = "fd00::";
              prefixLength = 64;
              via = "2001:db8:1::1";
            }
          ];
        };
      }
    );
  };

  nodes = {
    attacker = outside "192.0.2.2" "2001:db8:1::2";
    peer = outside "192.0.2.3" "2001:db8:1::3";
    client = {
      imports = [ common ];
      virtualisation.vlans = [ 2 ];
      networking = {
        interfaces.eth1 = lib.mkForce (address "10.0.0.2" "fd00::2");
        defaultGateway = "10.0.0.1";
        defaultGateway6 = "fd00::1";
      };
    };
    router =
      # The node's own packages, which include cidrwall from the module's overlay.
      { pkgs, ... }:
      {
        imports = [ common ];
        virtualisation = {
          vlans = [
            1
            2
          ];
          memorySize = 1536;
        };
        networking = {
          interfaces.eth1 = lib.mkForce (address "192.0.2.1" "2001:db8:1::1");
          interfaces.eth2 = lib.mkForce (address "10.0.0.1" "fd00::1");
        };
        boot.kernel.sysctl = {
          "net.ipv4.ip_forward" = 1;
          "net.ipv6.conf.all.forwarding" = 1;
        };
        environment.systemPackages = [
          pkgs.cidrwall
          pkgs.nftables
          pkgs.bpftools
          pkgs.curl
          pkgs.ethtool
          pkgs.jq
        ];
      };
  };

  scenario =
    name:
    {
      kernel ? null,
      # Extra configuration by node name.
      extra ? { },
      only ? null,
    }:
    pkgs.testers.runNixOSTest {
      name = "cidrwall-${name}${lib.optionalString (kernel != null) "-${kernel.suffix}"}";
      node.pkgsReadOnly = false;
      nodes =
        let
          all = lib.mapAttrs (name: node: {
            imports = [
              node
              (extra.${name} or { })
            ]
            ++ lib.optional (kernel != null && name == "router") {
              boot.kernelPackages = kernel.packages;
            };
          }) nodes;
        in
        if only == null then all else lib.getAttrs only all;
      # The shared helpers are not all used by every scenario.
      skipTypeCheck = true;
      skipLint = true;
      globalTimeout = 900;
      testScript = builtins.readFile ./prelude.py + builtins.readFile (./scenarios + "/${name}.py");
    };

  kernels = {
    # The oldest kernel with TCX.
    oldest = {
      suffix = "oldest";
      packages = pkgs.linuxPackages_6_6;
    };
    latest = {
      suffix = "latest";
      packages = pkgs.linuxPackages_latest;
    };
  };

  # Scenarios that depend on kernel behaviour run on the default kernel and both extremes.
  onEveryKernel =
    name: arguments:
    {
      ${name} = scenario name arguments;
    }
    // lib.mapAttrs' (
      suffix: kernel:
      lib.nameValuePair "${name}-${suffix}" (scenario name (arguments // { inherit kernel; }))
    ) kernels;
in
onEveryKernel "lists" { }
// onEveryKernel "nftables" { }
// onEveryKernel "xdp" { }
// onEveryKernel "tc" { }
// onEveryKernel "combined" {
  # A second WAN segment.
  extra.router.virtualisation.vlans = lib.mkForce [
    1
    2
    3
  ];
  extra.attacker.virtualisation.vlans = lib.mkForce [
    1
    3
  ];
}
// onEveryKernel "privileged" {
  only = [ "router" ];
  extra.router = {
    environment.systemPackages = [
      testBinaries
      pkgs.iproute2
      pkgs.iputils
      pkgs.procps
    ];
    virtualisation.memorySize = lib.mkForce 3072;
    virtualisation.cores = 4;
  };
}
// lib.mapAttrs scenario {
  lifecycle = { };
  config = { };
  observability = { };
  module.extra.router = import ./scenarios/module.nix;
  upgrade.extra.router.environment.systemPackages = [
    (pkgs.writeShellScriptBin "cidrwall-released" ''exec ${lib.getExe released} "$@"'')
  ];
}
