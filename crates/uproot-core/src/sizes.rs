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

/// A count as .NET's "N0" writes it: 1,234,567.
pub fn count(value: usize) -> String {
    let digits = value.to_string();
    let mut out = String::with_capacity(digits.len() + digits.len() / 3);
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    out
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

    #[test]
    fn counts_are_grouped_in_thousands() {
        assert_eq!(super::count(0), "0");
        assert_eq!(super::count(999), "999");
        assert_eq!(super::count(1000), "1,000");
        assert_eq!(super::count(1_234_567), "1,234,567");
    }
}
