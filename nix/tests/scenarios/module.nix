# The recommended deployment, configured only through the NixOS module.
{ pkgs, lib, ... }:

{
  networking = {
    nftables.enable = true;
    firewall = {
      enable = true;
      allowPing = false;
      filterForward = true;
      interfaces.eth2.allowedTCPPorts = [ 7000 ];
      # The exposed service.
      allowedUDPPorts = [ 7000 ];
    };
    nat = {
      enable = true;
      externalInterface = "eth1";
      internalInterfaces = [ "eth2" ];
    };
  };

  # Stands in for Blockmerge: the lists do not exist until this has run.
  systemd.services.producer = {
    serviceConfig = {
      Type = "oneshot";
      RemainAfterExit = true;
      StateDirectory = "producer";
    };
    script = ''
      sleep 2
      printf '%s\n' 192.0.2.2/32 2001:db8:1::2/128 > /var/lib/producer/inbound.txt
      printf '%s\n' 192.0.2.3/32 > /var/lib/producer/outbound.txt
    '';
  };

  services.cidrwall = {
    enable = true;
    package = pkgs.symlinkJoin {
      name = "cidrwall-chosen-package";
      paths = [ pkgs.cidrwall ];
      meta.mainProgram = "cidrwall";
    };
    after = [ "producer.service" ];
    readPaths = [ "/var/lib/producer" ];
    settings = {
      files = {
        inbound = "/var/lib/producer/inbound.txt";
        outbound = "/var/lib/producer/outbound.txt";
      };
      zones.WAN = [ "eth1" ];
      xdp = {
        mode = "generic";
        ipv4_max_entries = 1024;
        ipv6_max_entries = 1024;
        rules = [
          {
            blocklist = "inbound";
            ingress_zones = [ "WAN" ];
            connections = "new";
            udp = "track";
          }
        ];
      };
      tc = {
        ipv4_max_entries = 1024;
        ipv6_max_entries = 1024;
        rules = [
          {
            blocklist = "outbound";
            egress_zones = [ "WAN" ];
          }
        ];
      };
      metrics.listen = "127.0.0.1:9737";
      status.file = "/run/cidrwall/status.json";
    };
  };

  # The same host with nftables alone, which needs fewer privileges.
  specialisation.nftables-only.configuration.services.cidrwall.settings = {
    xdp = lib.mkForce { };
    tc = lib.mkForce { };
    metrics = lib.mkForce { };
    status = lib.mkForce { file = "/var/lib/status/cidrwall.json"; };
    rules.input = [
      {
        blocklist = "inbound";
        ingress_zones = [ "WAN" ];
        connections = "new";
      }
    ];
  };
}
