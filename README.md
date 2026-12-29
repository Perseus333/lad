# Lad

Secure ladder for privilege escalation - a minimal alternative to sudo/run0.

Authenticates one user against `/etc/shadow` and `exec`s a command as root.
No config, no PAM, no session caching, no logging.

## Usage

    lad COMMAND [ARG]...

## Install

On NixOS use the flake module, which installs the setuid wrapper at
`/run/wrappers/bin/lad`:

    imports = [ inputs.lad.nixosModules.default ];

Or install it manually:

    nix build .# && sudo install -D -o root -g wheel -m 4710 result/bin/lad /usr/local/bin/lad

## License

MIT
