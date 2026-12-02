use std::net::IpAddr;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    Attack,
    Pivot,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Color {
    Auto,
    Always,
    Never,
}

#[derive(Clone, Debug)]
pub struct Options {
    pub role: Role,
    pub listen: String,
    pub advertise: String,
    pub connect: String,
    pub token: String,
    pub fingerprint: String,
    pub probe: String,
    pub socks_port: u16,
    pub color: Color,
}

pub enum Command {
    Version(Color),
    Help(Option<Role>, Color),
    Run(Options),
}

pub fn parse(args: &[String]) -> Result<Command, String> {
    let (args, color) = extract_color(args)?;
    if args.is_empty() {
        return Ok(Command::Help(None, color));
    }
    if args.len() == 1 && matches!(args[0].as_str(), "--version" | "version" | "-V") {
        return Ok(Command::Version(color));
    }
    if args.len() == 1 && matches!(args[0].as_str(), "--help" | "-h") {
        return Ok(Command::Help(None, color));
    }
    let (role, rest) = match args[0].as_str() {
        "attack" => (Role::Attack, &args[1..]),
        "pivot" => (Role::Pivot, &args[1..]),
        s if s.starts_with('-') && args.iter().any(|a| matches!(a.as_str(), "--connect" | "-connect") || a.starts_with("--connect=") || a.starts_with("-connect=")) => (Role::Pivot, args.as_slice()),
        _ => return Err("choose attack or pivot; example: routedoctor pivot --connect HOST:8787 --token TOKEN --fingerprint SHA256".into()),
    };
    let mut o = Options {
        role,
        listen: "0.0.0.0:8787".into(),
        advertise: String::new(),
        connect: String::new(),
        token: String::new(),
        fingerprint: String::new(),
        probe: String::new(),
        socks_port: 1080,
        color,
    };
    let mut i = 0;
    while i < rest.len() {
        if matches!(rest[i].as_str(), "--help" | "-h") {
            return Ok(Command::Help(Some(role), color));
        }
        let (key, inline) = match rest[i].split_once('=') {
            Some((k, v)) => (k, Some(v)),
            None => (rest[i].as_str(), None),
        };
        if !key.starts_with('-') {
            return Err(format!("unexpected argument: {key}"));
        }
        let key = key.trim_start_matches('-');
        let value = if let Some(value) = inline {
            value.to_owned()
        } else {
            i += 1;
            rest.get(i)
                .filter(|s| !s.starts_with('-'))
                .ok_or_else(|| format!("--{key} needs a value"))?
                .clone()
        };
        match (key, role) {
            ("listen", Role::Attack) => o.listen = value,
            ("advertise", Role::Attack) => o.advertise = value,
            ("probe", Role::Attack) => o.probe = value,
            ("socks-port", Role::Attack) => {
                o.socks_port = value
                    .parse()
                    .ok()
                    .filter(|n| *n > 0)
                    .ok_or("--socks-port must be 1..65535")?
            }
            ("connect", Role::Pivot) => o.connect = value,
            ("token", Role::Pivot) => o.token = value,
            ("fingerprint", Role::Pivot) => o.fingerprint = value,
            _ => return Err(format!("unknown option for this role: --{key}")),
        }
        i += 1;
    }
    if role == Role::Attack {
        if o.advertise.parse::<IpAddr>().is_err() && !valid_host(&o.advertise) {
            return Err("--advertise must be the attack IP or DNS reachable from pivot".into());
        }
        let (_, port) = split_address(&o.listen)?;
        if port == o.socks_port {
            return Err("control and SOCKS listeners need different ports".into());
        }
        if !o.probe.is_empty() {
            split_address(&o.probe)?;
        }
    } else {
        split_address(&o.connect)?;
        if o.token.is_empty() {
            return Err("pivot needs --token from attack mode".into());
        }
        let fp = o.fingerprint.replace(':', "");
        if fp.len() != 64 || !fp.bytes().all(|c| c.is_ascii_hexdigit()) {
            return Err("--fingerprint must be SHA-256 hex from attack mode".into());
        }
    }
    Ok(Command::Run(o))
}

fn extract_color(args: &[String]) -> Result<(Vec<String>, Color), String> {
    let mut rest = Vec::new();
    let mut color = Color::Auto;
    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        let value = if matches!(arg.as_str(), "--color" | "-color") {
            i += 1;
            Some(
                args.get(i)
                    .ok_or("--color needs auto, always, or never")?
                    .as_str(),
            )
        } else {
            arg.strip_prefix("--color=")
                .or_else(|| arg.strip_prefix("-color="))
        };
        if let Some(value) = value {
            color = match value {
                "auto" => Color::Auto,
                "always" => Color::Always,
                "never" => Color::Never,
                _ => return Err("--color must be auto, always, or never".into()),
            };
        } else {
            rest.push(arg.clone());
        }
        i += 1;
    }
    Ok((rest, color))
}

fn valid_host(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 253
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'.' || c == b'-')
}

pub fn split_address(s: &str) -> Result<(String, u16), String> {
    let (host, port) = s
        .rsplit_once(':')
        .ok_or_else(|| format!("expected host:port, got {s}"))?;
    let host = if host.starts_with('[') && host.ends_with(']') {
        &host[1..host.len() - 1]
    } else if host.contains(':') {
        return Err("IPv6 addresses need brackets: [::1]:8787".into());
    } else {
        host
    };
    let port = port
        .parse::<u16>()
        .ok()
        .filter(|p| *p > 0)
        .ok_or_else(|| format!("port must be 1..65535 in {s}"))?;
    if host.is_empty() || (host.parse::<IpAddr>().is_err() && !valid_host(host)) {
        return Err(format!("invalid host in {s}"));
    }
    Ok((host.into(), port))
}

pub fn address(host: &str, port: u16) -> String {
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn args(a: &[&str]) -> Vec<String> {
        a.iter().map(|a| a.to_string()).collect()
    }
    #[test]
    fn help_and_version_preserve_global_color_choice() {
        for a in [
            args(&["--color", "always"]),
            args(&["--help", "--color=always"]),
        ] {
            assert!(matches!(
                parse(&a).unwrap(),
                Command::Help(None, Color::Always)
            ));
        }
        assert!(matches!(
            parse(&args(&["pivot", "--help", "--color", "never"])).unwrap(),
            Command::Help(Some(Role::Pivot), Color::Never)
        ));
        assert!(matches!(
            parse(&args(&["--version", "--color", "never"])).unwrap(),
            Command::Version(Color::Never)
        ));
        assert!(parse(&args(&["--color", "invalid"])).is_err());
    }
    #[test]
    fn explicit_and_implicit_pivot() {
        for prefix in [vec!["pivot", "--connect"], vec!["--connect"]] {
            let mut a = prefix;
            a.extend(["192.0.2.1:8787", "--token", "example", "--fingerprint"]);
            let mut a = args(&a);
            a.push("AB".repeat(32));
            match parse(&a).unwrap() {
                Command::Run(o) => assert_eq!(o.role, Role::Pivot),
                _ => panic!("expected pivot"),
            }
        }
    }
    #[test]
    fn rejects_invalid_ports_and_options() {
        assert!(parse(&args(&[
            "attack",
            "--advertise",
            "192.0.2.1",
            "--socks-port",
            "0"
        ]))
        .is_err());
        assert!(parse(&args(&[
            "attack",
            "--advertise",
            "192.0.2.1",
            "--listen",
            "127.0.0.1:1080"
        ]))
        .is_err());
        assert!(parse(&args(&[
            "attack",
            "--advertise",
            "192.0.2.1",
            "--backend",
            "chisel"
        ]))
        .is_err());
    }
    #[test]
    fn ipv6_address_round_trip() {
        assert_eq!(
            split_address(&address("::1", 8787)).unwrap(),
            ("::1".into(), 8787)
        );
    }
}
