{ pkgs, ladModule }:
pkgs.testers.nixosTest {
  name = "lad-vm";

  nodes.machine = { pkgs, ... }: {
    imports = [ ladModule ];

    users.mutableUsers = false;
    users.users.alice = {
      uid = 1000;
      isNormalUser = true;
      hashedPassword = "$6$salt1234$Zr07alHmuONZlfKILiGKKULQZaBG6Qmf5smHCNH35KnciTapZ7dItwaCv5SKZ1xH9ydG59SCgkdtsTqVWGhk81";
      extraGroups = [ "wheel" ];
    };
    users.users.bob = {
      uid = 1001;
      isNormalUser = true;
      extraGroups = [ "wheel" ];
    };

    environment.systemPackages = with pkgs; [ bash coreutils python3 ];
  };

  testScript = ''
    machine.wait_for_unit("multi-user.target")
    machine.succeed("test -u /run/wrappers/bin/lad")
    machine.succeed("cp ${pkgs.writeText "lad-vm-test.py" (builtins.readFile ./vm_test.py)} /tmp/lad_vm_test.py")
    machine.succeed("python3 /tmp/lad_vm_test.py")
  '';
}
