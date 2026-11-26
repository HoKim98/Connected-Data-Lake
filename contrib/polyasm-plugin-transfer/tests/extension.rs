use ::polyasm_plugin_transfer::Transfer;
use ::polyasm_plugin_transfer::{Descriptor, Name, consts::NAMESPACE};

#[test]
fn test_transfer_moves() {
    let from = *b"abcdefghijkl";
    let mut to = [b'.'; 16];
    let block = Descriptor {
        fragment: 2,
        extents: [3, 2, 1, 1, 1, 1, 1],
        from: [2, 6, 0, 0, 0, 0, 0],
        to: [3, 8, 0, 0, 0, 0, 0],
    };
    // SAFETY: every fragment lies inside `from` and `to`.
    unsafe {
        <u8 as Transfer>::copy_strided(block, to.as_mut_ptr(), from.as_ptr())
    };
    assert_eq!(&to, b"ab.cd.efgh.ij.kl");
    let mut filled = [b'.'; 6];
    let fill = Descriptor {
        fragment: 2,
        extents: [3, 1, 1, 1, 1, 1, 1],
        from: [0; 7],
        to: [2, 0, 0, 0, 0, 0, 0],
    };
    // SAFETY: every fragment lies inside `from` and `filled`.
    unsafe {
        <u8 as Transfer>::copy_strided(fill, filled.as_mut_ptr(), from.as_ptr())
    };
    assert_eq!(&filled, b"ababab");
    let empty = Descriptor {
        extents: [0, 1, 1, 1, 1, 1, 1],
        ..fill
    };
    // SAFETY: the descriptor moves zero fragments.
    unsafe {
        <u8 as Transfer>::copy_strided(
            empty,
            filled.as_mut_ptr(),
            from.as_ptr(),
        )
    };
    assert_eq!(&filled, b"ababab");
    let mut rows = [0; 4];
    <u8 as Transfer>::gather_rows(2, &[2, 0], b"abcdef", &mut rows);
    assert_eq!(&rows, b"efab");
    let mut table = *b"......";
    <u8 as Transfer>::scatter_rows(2, &[2, 0], b"xyzw", &mut table);
    assert_eq!(&table, b"zw..xy");
}

#[test]
fn test_transfer_names() {
    assert_eq!(NAMESPACE, "transfer");
    assert_eq!("copy_strided".parse(), Ok(Name::CopyStrided));
    assert_eq!("gather_rows".parse(), Ok(Name::GatherRows));
    assert_eq!("scatter_rows".parse(), Ok(Name::ScatterRows));
    assert_eq!("copy".parse::<Name>(), Err(()));
}
