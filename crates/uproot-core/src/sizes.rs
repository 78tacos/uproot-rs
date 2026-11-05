//! Disk sizes as a person reads them.

/// "1.4 GB", "230 MB", "12 KB", "512 B".
pub fn format(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    let b = bytes as f64;
    if bytes >= 1024 * 1024 * 1024 {
        format!("{} GB", one_decimal(b / (KB * KB * KB)))
    } else if bytes >= 1024 * 1024 {
        format!("{} MB", one_decimal(b / (KB * KB)))
    } else if bytes >= 1024 {
        format!("{} KB", one_decimal(b / KB))
    } else {
        format!("{bytes} B")
    }
}

/// .NET's "0.#": one decimal place, dropped when it is zero.
fn one_decimal(value: f64) -> String {
    let rounded = (value * 10.0).round() / 10.0;
    if rounded.fract() == 0.0 { format!("{rounded:.0}") } else { format!("{rounded:.1}") }
}

#[cfg(test)]
mod tests {
    #[test]
    fn sizes_read_naturally() {
        assert_eq!(super::format(512), "512 B");
        assert_eq!(super::format(12 * 1024), "12 KB");
        assert_eq!(super::format(1536 * 1024), "1.5 MB");
        assert_eq!(super::format(2_684_354_560), "2.5 GB");
    }
}
