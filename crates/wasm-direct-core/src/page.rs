pub use crate::consts::page::{PAGE_EXP, PAGE_MASK, PAGE_SIZE};

#[inline]
pub const fn is_page_size(value: usize) -> bool {
    value & PAGE_MASK == 0
}

#[inline]
pub const fn page_size(value: usize) -> usize {
    value & !PAGE_MASK
}

#[inline]
pub const fn page_size_upper(value: usize) -> usize {
    value.next_multiple_of(PAGE_SIZE)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_page_size() {
        assert!(is_page_size(0));
        assert!(!is_page_size(1));
        assert!(!is_page_size(4095));
        assert!(is_page_size(4096));
        assert!(!is_page_size(4097));

        assert_eq!(page_size(0), 0);
        assert_eq!(page_size(1), 0);
        assert_eq!(page_size(4095), 0);
        assert_eq!(page_size(4096), 4096);
        assert_eq!(page_size(4097), 4096);

        assert_eq!(page_size_upper(0), 0);
        assert_eq!(page_size_upper(1), 4096);
        assert_eq!(page_size_upper(4095), 4096);
        assert_eq!(page_size_upper(4096), 4096);
        assert_eq!(page_size_upper(4097), 8192);
    }
}
