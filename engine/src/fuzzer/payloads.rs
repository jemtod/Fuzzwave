use crate::types::PayloadCategory;

// Payload sengaja berupa marker deteksi sederhana. Katalog ini tidak mencoba
// mengambil data, memasang persistence, atau mengubah state target.
const XSS_PAYLOADS: &[&str] = &["<fuzzwave-xss-marker>", "\"fuzzwave-xss-marker\""];
const SQLI_PAYLOADS: &[&str] = &["fuzzwave'", "fuzzwave\""];
const SSTI_PAYLOADS: &[&str] = &["{{fuzzwave_ssti_marker}}", "${fuzzwave_ssti_marker}"];
const PATH_TRAVERSAL_PAYLOADS: &[&str] =
    &["../../../../etc/passwd", "..\\..\\..\\Windows\\win.ini"];

pub fn for_category(category: PayloadCategory) -> &'static [&'static str] {
    match category {
        PayloadCategory::Xss => XSS_PAYLOADS,
        PayloadCategory::Sqli => SQLI_PAYLOADS,
        PayloadCategory::Ssti => SSTI_PAYLOADS,
        PayloadCategory::PathTraversal => PATH_TRAVERSAL_PAYLOADS,
    }
}

pub fn count_for(categories: &[PayloadCategory]) -> usize {
    categories
        .iter()
        .map(|category| for_category(*category).len())
        .sum()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exposes_detection_payloads_by_category() {
        assert!(for_category(PayloadCategory::Xss)
            .iter()
            .any(|payload| payload.contains("fuzzwave")));
        assert_eq!(count_for(&[PayloadCategory::Xss, PayloadCategory::Sqli]), 4);
    }
}
