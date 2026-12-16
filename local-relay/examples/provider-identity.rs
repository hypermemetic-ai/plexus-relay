//! Local enrollment only. Print a public pin for a named private Locus directory.
fn main() -> std::io::Result<()> {
    let dir = std::env::args_os()
        .nth(1)
        .ok_or_else(|| std::io::Error::other("expected a Locus directory"))?;
    println!(
        "{}",
        plexus_locus::providers::public_identity(std::path::Path::new(&dir))?
    );
    Ok(())
}
