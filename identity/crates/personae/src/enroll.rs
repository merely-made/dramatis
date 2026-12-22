use crate::ssh_ca::{CertMintError, SshCertAuthority};

pub const ENROLLMENT_MARKER: &str = "personae-ca-v1";

pub fn user_trust_line(
    ca: &SshCertAuthority,
    principals: &[String],
) -> Result<String, CertMintError> {
    let key = ca.trusted_user_ca_line()?;
    let key = key.trim_end();
    let mut fields = key.split_whitespace();
    let algorithm = fields.next().unwrap_or_default();
    let material = fields.next().unwrap_or_default();
    let options = if principals.is_empty() {
        "cert-authority".to_string()
    } else {
        format!("cert-authority,principals=\"{}\"", principals.join(","))
    };
    Ok(format!(
        "{options} {algorithm} {material} {ENROLLMENT_MARKER}"
    ))
}

pub fn user_install_script(line: &str) -> String {
    format!(
        "set -eu\n\
         umask 077\n\
         mkdir -p \"$HOME/.ssh\"\n\
         touch \"$HOME/.ssh/authorized_keys\"\n\
         tmp=$(mktemp \"$HOME/.ssh/.personae.XXXXXX\")\n\
         grep -v '{ENROLLMENT_MARKER}' \"$HOME/.ssh/authorized_keys\" > \"$tmp\" || true\n\
         printf '%s\\n' '{line}' >> \"$tmp\"\n\
         cat \"$tmp\" > \"$HOME/.ssh/authorized_keys\"\n\
         rm -f \"$tmp\"\n\
         chmod 700 \"$HOME/.ssh\"\n\
         chmod 600 \"$HOME/.ssh/authorized_keys\"\n\
         echo enrolled\n"
    )
}

pub fn system_sshd_snippet(
    ca: &SshCertAuthority,
    ca_path: &str,
    host_cert_path: Option<&str>,
) -> Result<String, CertMintError> {
    let mut out = String::new();
    out.push_str("# Run as root on the target, then: sshd -t && systemctl reload sshd\n");
    out.push_str("#   (macOS: sudo launchctl kickstart -k system/com.openssh.sshd)\n");
    out.push_str(&format!(
        "cat > {ca_path} <<'EOF'\n{}\nEOF\nchmod 644 {ca_path}\n\n",
        ca.trusted_user_ca_line()?.trim_end()
    ));
    out.push_str("# in /etc/ssh/sshd_config:\n");
    out.push_str(&format!("TrustedUserCAKeys {ca_path}\n"));
    if let Some(path) = host_cert_path {
        out.push_str(&format!("HostCertificate {path}\n"));
        out.push_str("# ...and clients need only the @cert-authority line below in known_hosts,\n");
        out.push_str("# which is what retires first-contact host-key prompts entirely.\n");
    }
    Ok(out)
}

pub fn known_hosts_line(ca: &SshCertAuthority, patterns: &str) -> Result<String, CertMintError> {
    ca.known_hosts_ca_line(patterns)
}

const DEVICE_ID_DOMAIN: &[u8] = b"personae/ssh-device/v1";

pub fn device_id_for_host(host: &str) -> crate::carry::DeviceId {
    let mut hasher = blake3::Hasher::new();
    hasher.update(DEVICE_ID_DOMAIN);
    hasher.update(host.to_ascii_lowercase().as_bytes());
    let digest = hasher.finalize();
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&digest.as_bytes()[..16]);
    crate::carry::DeviceId::from_uuid(uuid::Uuid::from_bytes(bytes))
}

pub fn local_host_name() -> String {
    gethostname::gethostname()
        .to_string_lossy()
        .to_ascii_lowercase()
}

pub fn local_device_id() -> crate::carry::DeviceId {
    device_id_for_host(&local_host_name())
}

pub fn split_target(target: &str) -> (Option<&str>, &str) {
    match target.split_once('@') {
        Some((user, host)) => (Some(user), host),
        None => (None, target),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::InMemoryProvider;

    fn ca() -> SshCertAuthority {
        SshCertAuthority::derive(&InMemoryProvider::from_seed([1; 32])).unwrap()
    }

    #[test]
    fn the_trust_line_is_a_cert_authority_line_with_our_marker() {
        let line = user_trust_line(&ca(), &["markik".to_string()]).unwrap();
        assert!(line.starts_with("cert-authority,principals=\"markik\" ssh-ed25519 "));
        assert!(line.ends_with(ENROLLMENT_MARKER));
        assert_eq!(line.lines().count(), 1);
    }

    #[test]
    fn no_principals_means_no_principals_restriction() {
        let line = user_trust_line(&ca(), &[]).unwrap();
        assert!(line.starts_with("cert-authority ssh-ed25519 "));
        assert!(!line.contains("principals="));
    }

    #[test]
    fn several_principals_are_comma_joined_inside_one_quoted_field() {
        let line = user_trust_line(&ca(), &["markik".into(), "research".into()]).unwrap();
        assert!(line.contains("principals=\"markik,research\""));
    }

    #[test]
    fn the_install_script_filters_before_it_appends() {
        let script = user_install_script("cert-authority ssh-ed25519 AAAA test");
        let filter = script.find("grep -v").expect("filters old lines");
        let append = script.find(">> \"$tmp\"").expect("appends the new line");
        assert!(filter < append, "the filter has to run before the append");
        assert!(script.contains("umask 077"));
        assert!(script.contains("chmod 600 \"$HOME/.ssh/authorized_keys\""));
    }

    #[test]
    fn device_ids_are_stable_per_host_and_case_insensitive() {
        assert_eq!(
            device_id_for_host("q-pc.local"),
            device_id_for_host("Q-PC.local")
        );
        assert_ne!(
            device_id_for_host("q-pc.local"),
            device_id_for_host("thinkpad.local")
        );
    }

    #[test]
    fn targets_split_into_user_and_host() {
        assert_eq!(
            split_target("markik@q-pc.local"),
            (Some("markik"), "q-pc.local")
        );
        assert_eq!(split_target("q-pc.local"), (None, "q-pc.local"));
    }

    #[test]
    fn the_system_snippet_is_instructions_and_not_commands_we_run() {
        let ca = ca();
        let snippet = system_sshd_snippet(
            &ca,
            "/etc/ssh/personae_ca.pub",
            Some("/etc/ssh/host-cert.pub"),
        )
        .unwrap();
        assert!(snippet.contains("TrustedUserCAKeys /etc/ssh/personae_ca.pub"));
        assert!(snippet.contains("HostCertificate /etc/ssh/host-cert.pub"));
        assert!(snippet.starts_with("# Run as root on the target"));

        let without = system_sshd_snippet(&ca, "/etc/ssh/personae_ca.pub", None).unwrap();
        assert!(!without.contains("HostCertificate"));
    }
}
