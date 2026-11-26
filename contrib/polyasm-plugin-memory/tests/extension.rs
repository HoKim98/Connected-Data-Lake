use ::polyasm_plugin_memory::Memory;
use ::polyasm_plugin_memory::{Name, consts::NAMESPACE};

#[test]
fn test_memory_regions() {
    let mut bytes = *b"abcdef";
    <u8 as Memory>::fetch(bytes.as_ptr().wrapping_add(4096));
    let at = bytes.as_mut_ptr();
    // SAFETY: every region lies inside `bytes` or a literal.
    unsafe {
        <u8 as Memory>::copy(at, b"xy".as_ptr(), 2);
        assert_eq!(&bytes, b"xycdef");
        <u8 as Memory>::copy_within(at.add(1), at, 4);
        assert_eq!(&bytes, b"xxycdf");
        <u8 as Memory>::copy_within(at, at.add(2), 4);
        assert_eq!(&bytes, b"ycdfdf");
        <u8 as Memory>::fill(at.add(1), b'z', 3);
        assert_eq!(&bytes, b"yzzzdf");
        <u8 as Memory>::fill(at, 0, 0);
        assert_eq!(
            <u8 as Memory>::compare(b"abc".as_ptr(), b"abc".as_ptr(), 3),
            0
        );
        assert_eq!(
            <u8 as Memory>::compare(b"abc".as_ptr(), b"abd".as_ptr(), 3),
            -1
        );
        assert_eq!(<u8 as Memory>::compare(b"b".as_ptr(), b"a".as_ptr(), 1), 1);
        assert_eq!(
            <u8 as Memory>::compare([200].as_ptr(), [100].as_ptr(), 1),
            100
        );
        assert_eq!(<u8 as Memory>::compare(b"x".as_ptr(), b"y".as_ptr(), 0), 0);
    }
}

#[test]
fn test_memory_searches() {
    let haystack = b"abcabc";
    assert_eq!(<u8 as Memory>::find(haystack, b'c'), Some(2));
    assert_eq!(<u8 as Memory>::find(haystack, b'z'), None);
    assert_eq!(<u8 as Memory>::find(b"", b'a'), None);
    assert_eq!(<u8 as Memory>::find_last(haystack, b'c'), Some(5));
    assert_eq!(<u8 as Memory>::find_last(haystack, b'z'), None);
    assert_eq!(<u8 as Memory>::find_two(haystack, b'z', b'b'), Some(1));
    assert_eq!(<u8 as Memory>::find_two(haystack, b'y', b'z'), None);
    assert_eq!(<u8 as Memory>::find_last_two(haystack, b'a', b'z'), Some(3));
    assert_eq!(
        <u8 as Memory>::find_three(haystack, b'x', b'y', b'c'),
        Some(2)
    );
    assert_eq!(<u8 as Memory>::find_three(haystack, b'x', b'y', b'z'), None);
    assert_eq!(
        <u8 as Memory>::find_last_three(haystack, b'b', b'x', b'y'),
        Some(4)
    );
    assert_eq!(
        <u8 as Memory>::find_substring(b"records record", b"record"),
        Some(0)
    );
    assert_eq!(
        <u8 as Memory>::find_substring(b"xrecord", b"record"),
        Some(1)
    );
    assert_eq!(<u8 as Memory>::find_substring(b"aab", b"ab"), Some(1));
    assert_eq!(<u8 as Memory>::find_substring(b"abc", b""), Some(0));
    assert_eq!(<u8 as Memory>::find_substring(b"", b""), Some(0));
    assert_eq!(<u8 as Memory>::find_substring(b"ab", b"abc"), None);
    assert_eq!(<u8 as Memory>::find_substring(b"abab", b"ba"), Some(1));
    assert_eq!(<u8 as Memory>::find_substring(b"abab", b"bb"), None);
}

#[test]
fn test_memory_runs() {
    // The searches and the comparison over runs of 64 bytes and the bytes
    // past the last run.

    let mut haystack = [b'.'; 200];
    haystack[70] = b'a';
    haystack[130] = b'b';
    haystack[190] = b'a';
    haystack[150..156].copy_from_slice(b"record");
    assert_eq!(<u8 as Memory>::find(&haystack, b'a'), Some(70));
    assert_eq!(<u8 as Memory>::find(&haystack, b'z'), None);
    assert_eq!(<u8 as Memory>::find_last(&haystack, b'a'), Some(190));
    assert_eq!(<u8 as Memory>::find_last(&haystack[..100], b'a'), Some(70));
    assert_eq!(<u8 as Memory>::find_two(&haystack, b'z', b'b'), Some(130));
    assert_eq!(
        <u8 as Memory>::find_last_three(&haystack, b'b', b'x', b'y'),
        Some(130)
    );
    assert_eq!(
        <u8 as Memory>::find_substring(&haystack, b"record"),
        Some(150)
    );
    assert_eq!(<u8 as Memory>::find_substring(&haystack, b"..b"), Some(128));
    assert_eq!(<u8 as Memory>::find_substring(&haystack, b"recorx"), None);
    let mut other = haystack;
    // SAFETY: both arrays hold the 200 bytes each call reads.
    unsafe {
        assert_eq!(
            <u8 as Memory>::compare(haystack.as_ptr(), other.as_ptr(), 200),
            0
        );
        other[140] = b'/';
        assert_eq!(
            <u8 as Memory>::compare(haystack.as_ptr(), other.as_ptr(), 200),
            -1
        );
        assert_eq!(
            <u8 as Memory>::compare(haystack.as_ptr(), other.as_ptr(), 140),
            0
        );
    }
}

#[test]
fn test_memory_names() {
    let names = [
        ("copy", Name::Copy),
        ("copy_within", Name::CopyWithin),
        ("fill", Name::Fill),
        ("compare", Name::Compare),
        ("find", Name::Find),
        ("find_last", Name::FindLast),
        ("find_two", Name::FindTwo),
        ("find_last_two", Name::FindLastTwo),
        ("find_three", Name::FindThree),
        ("find_last_three", Name::FindLastThree),
        ("find_substring", Name::FindSubstring),
        ("fetch", Name::Fetch),
    ];
    for (name, function) in names {
        assert_eq!(name.parse(), Ok(function));
    }
    let every = |name| match name {
        Name::Copy | Name::CopyWithin | Name::Fill | Name::Compare => "region",
        Name::Find
        | Name::FindLast
        | Name::FindTwo
        | Name::FindLastTwo
        | Name::FindThree
        | Name::FindLastThree
        | Name::FindSubstring => "search",
        Name::Fetch => "hint",
    };
    assert_eq!(every(Name::FindSubstring), "search");
    let shapes = [(Name::Fill, (3, 0)), (Name::Compare, (3, 1))];
    let shapes = shapes.into_iter().chain([
        (Name::FindLast, (3, 2)),
        (Name::FindTwo, (4, 2)),
        (Name::FindSubstring, (4, 2)),
        (Name::FindLastThree, (5, 2)),
        (Name::Fetch, (1, 0)),
    ]);
    for (function, shape) in shapes {
        assert_eq!(function.shape(), shape, "{function:?}");
    }
    assert_eq!("memchr".parse::<Name>(), Err(()));
    assert_eq!(NAMESPACE, "memory");
}
