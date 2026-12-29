//! Tests for password hash verification across the schemes found in
//! /etc/shadow on mainstream Linux distributions.

use super::*;
use std::ffi::OsString;
use std::os::unix::ffi::OsStringExt;

const PASSWORD: &[u8] = b"password";

/// yescrypt ($y$): default on Fedora, Arch, Debian 13+.
const YESCRYPT: &str = "$y$j9T$LdJMENpBABJJ3hIHjB1Bi.$dVrrgQpi8HfizKp3MtK6n6yM/fbp5txumOr8nEe8rkC";

/// sha512crypt ($6$): traditional default on Debian, Ubuntu, RHEL.
const SHA512CRYPT: &str =
    "$6$salt1234$Zr07alHmuONZlfKILiGKKULQZaBG6Qmf5smHCNH35KnciTapZ7dItwaCv5SKZ1xH9ydG59SCgkdtsTqVWGhk81";

/// sha256crypt ($5$): older Fedora/RHEL default, still common.
const SHA256CRYPT: &str = "$5$salt1234$gE8KpYvD9LAzPTx6KeNXM9OePUXoSspwHExbyJVN.0/";

/// md5crypt ($1$): legacy, still found on old systems.
const MD5CRYPT: &str = "$1$5pZSV9va$azfrPr6af3Fc7dLblQXVa0";

/// bcrypt ($2b$): BSD and some Linux setups.
const BCRYPT: &str = "$2b$05$cUH3m0h.69dU3fQd1IAgRerxcupInZTF5Hk48/wNt8xT9oAWbAv6K";

#[test]
fn verifies_yescrypt() {
    assert!(verify_password(YESCRYPT, b"pw"));
    assert!(!verify_password(YESCRYPT, PASSWORD));
    assert!(!verify_password(YESCRYPT, b""));
}

#[test]
fn verifies_sha512crypt() {
    assert!(verify_password(SHA512CRYPT, PASSWORD));
    assert!(!verify_password(SHA512CRYPT, b"Password"));
    assert!(!verify_password(SHA512CRYPT, b""));
}

#[test]
fn verifies_sha256crypt() {
    assert!(verify_password(SHA256CRYPT, PASSWORD));
    assert!(!verify_password(SHA256CRYPT, b"Password"));
    assert!(!verify_password(SHA256CRYPT, b""));
}

#[test]
fn verifies_md5crypt() {
    assert!(verify_password(MD5CRYPT, PASSWORD));
    assert!(!verify_password(MD5CRYPT, b"Password"));
    assert!(!verify_password(MD5CRYPT, b""));
}

#[test]
fn verifies_bcrypt() {
    assert!(verify_password(BCRYPT, PASSWORD));
    assert!(!verify_password(BCRYPT, b"Password"));
    assert!(!verify_password(BCRYPT, b""));
}

#[test]
fn verifies_bcrypt_2a_and_2y_variants() {
    for prefix in ["$2a$", "$2y$"] {
        let hash = format!("{prefix}{}", &BCRYPT[4..]);
        assert!(verify_password(&hash, PASSWORD), "{prefix}");
    }
}

#[test]
fn verifies_legacy_des_crypt() {
    // 13-character traditional crypt(3) hash, no "$" prefix.
    assert!(verify_password("xOAFZqRz5RduI", PASSWORD));
    assert!(!verify_password("xOAFZqRz5RduI", b"wrong"));
}

#[test]
fn rejects_locked_account_markers() {
    for hash in ["!", "*", "!!", "!$y$j9T$salt$hash", "x"] {
        assert!(!verify_password(hash, PASSWORD), "{hash}");
    }
}

#[test]
fn rejects_empty_and_malformed_hashes() {
    for hash in [
        "",
        "$y$",
        "$y$j9T$",
        "$y$j9T$salt",
        "$6$",
        "$6$salt",
        "$5$",
        "$5$salt",
        "$1$",
        "$1$salt",
        "$2b$",
        "$2b$05$short",
        "$9$salt$hash",
        "$y$j9T$!!!$!!!",
        "not-a-hash",
    ] {
        assert!(!verify_password(hash, PASSWORD), "{hash}");
    }
}

#[test]
fn rejects_correct_password_against_different_scheme() {
    // Same password, different hash strings must not cross-verify.
    assert!(!verify_password(SHA512CRYPT, b"pw"));
    assert!(!verify_password(YESCRYPT, PASSWORD));
}

#[test]
fn rejects_hash_with_corrupted_body() {
    for hash in [SHA512CRYPT, SHA256CRYPT, MD5CRYPT, BCRYPT, YESCRYPT] {
        let corrupted = format!("{}X", &hash[..hash.len() - 1]);
        assert!(!verify_password(&corrupted, PASSWORD), "{hash}");
    }
}

#[test]
fn handles_non_ascii_password() {
    assert!(!verify_password(SHA512CRYPT, "pässwörd".as_bytes()));
}

#[test]
fn verifies_sha512crypt_with_custom_rounds() {
    // sha512crypt hash of "password" with rounds=1000.
    let hash = "$6$rounds=1000$82R6O.VQ/oFYhTlS$CAzPZDkLFSSY8sAfg0ODlw9wsO0jEsoPxp2XJhfyIl2zotu/.YvNd7fs2hZ6WdwmvfOknFOtWkhKKw2DOOwwc/";
    assert!(verify_password(hash, PASSWORD));
    assert!(!verify_password(hash, b"Password"));
}

#[test]
fn rejects_hash_with_trailing_whitespace() {
    for suffix in [" ", "\n", "\t"] {
        let hash = format!("{SHA512CRYPT}{suffix}");
        assert!(!verify_password(&hash, PASSWORD), "{hash}");
    }
}

#[test]
fn verifies_non_ascii_password() {
    // sha512crypt hash of "pässwörd".
    let hash = "$6$LayxpsF/X5wa8sR6$fD54oWrbP9TxEM5SOPbQhoXizVn8zoSEruytAg5UZxy86VWMNqIys1xzggOZ.cuT8jULKlurcc6btfFYRYJAP.";
    assert!(verify_password(hash, "pässwörd".as_bytes()));
    assert!(!verify_password(hash, "password".as_bytes()));
}

#[test]
fn verifies_long_password() {
    // sha512crypt hash of 64 'a' bytes.
    let hash = "$6$pRE9ptwXDUP4ln5p$hdXMEp0kTEqdt3P0ZxPg/5ggdZ..M8AIRmXrXZaYQOlUoLU8lTuK7f4OU6dKOO3rCz2jW4RS1rWCbcGaPUdq30";
    let password = "a".repeat(64);
    assert!(verify_password(hash, password.as_bytes()));
    assert!(!verify_password(hash, &password.as_bytes()[..63]));
}

#[test]
fn rejects_passwords_with_extra_bytes() {
    for hash in [SHA512CRYPT, YESCRYPT] {
        for suffix in [b"\0".as_slice(), b"\n", b" ", b"\t"] {
            let mut password = PASSWORD.to_vec();
            password.extend_from_slice(suffix);
            assert!(!verify_password(hash, &password), "{hash} {suffix:?}");
        }
    }
}

#[test]
fn authenticate_rejects_unknown_uid_before_prompting() {
    let err = authenticate(Uid::from_raw(u32::MAX)).unwrap_err();
    assert!(err.to_string().contains("unknown user"), "{err}");
}

#[test]
fn authenticate_fails_before_prompting_when_shadow_unreadable() {
    if getuid().is_root() {
        return;
    }
    let uid = getuid();
    let err = authenticate(uid).unwrap_err();
    assert!(err.to_string().contains("Permission denied"), "{err}");
}

#[test]
fn parses_env_assignment() {
    assert_eq!(
        env_assignment(OsStr::new("FOO=bar")),
        Some(("FOO".to_string(), "bar".to_string()))
    );
}

#[test]
fn env_assignment_keeps_equals_in_value() {
    assert_eq!(
        env_assignment(OsStr::new("OPTS=a=b=c")),
        Some(("OPTS".to_string(), "a=b=c".to_string()))
    );
}

#[test]
fn env_assignment_allows_empty_value() {
    assert_eq!(
        env_assignment(OsStr::new("FOO=")),
        Some(("FOO".to_string(), String::new()))
    );
}

#[test]
fn env_assignment_allows_spaces_in_name_and_value() {
    assert_eq!(
        env_assignment(OsStr::new("A B=hello world")),
        Some(("A B".to_string(), "hello world".to_string()))
    );
}

#[test]
fn rejects_empty_name() {
    assert_eq!(env_assignment(OsStr::new("=bar")), None);
    assert_eq!(env_assignment(OsStr::new("=")), None);
}

#[test]
fn rejects_args_without_equals() {
    for arg in ["id", "-h", "--help", "sh", "a", ""] {
        assert_eq!(env_assignment(OsStr::new(arg)), None, "{arg}");
    }
}

#[test]
fn rejects_non_utf8_assignment() {
    let arg = OsString::from_vec(vec![b'F', b'O', b'O', b'=', 0xff, 0xfe]);
    assert_eq!(env_assignment(&arg), None);
    let arg = OsString::from_vec(vec![0xff, b'=', b'1']);
    assert_eq!(env_assignment(&arg), None);
}

#[test]
fn rejects_nul_bytes_in_name_or_value() {
    assert_eq!(env_assignment(OsStr::new("FOO=a\0b")), None);
    assert_eq!(env_assignment(OsStr::new("FO\0O=bar")), None);
    assert_eq!(env_assignment(OsStr::new("FOO=\0")), None);
}

#[test]
fn assignment_of_fixed_var_is_still_parsed_as_assignment() {
    // The fixed PATH/HOME/USER/TERM are applied before user assignments, so
    // user assignments win at exec time; parsing itself does not special-case them.
    assert_eq!(
        env_assignment(OsStr::new("PATH=/tmp")),
        Some(("PATH".to_string(), "/tmp".to_string()))
    );
}
