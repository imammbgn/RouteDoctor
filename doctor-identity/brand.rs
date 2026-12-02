//! Reusable Doctor artwork; no runtime dependencies or separate asset files.
use std::io::{self, Write};

pub const ART: &str = include_str!("doctor-default.txt");

pub fn print_banner(w: &mut impl Write, product: &str, version: &str) -> io::Result<()> {
    writeln!(w, "\n{ART}\n  {product} {version}\n")
}
