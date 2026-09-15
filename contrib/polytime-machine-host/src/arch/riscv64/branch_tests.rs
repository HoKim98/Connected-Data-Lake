use super::*;

#[test]
fn conditional_veneer_preserves_relations_and_reaches_far_targets() {
    for condition in [
        BranchCondition::Equal,
        BranchCondition::NotEqual,
        BranchCondition::LessSigned,
        BranchCondition::GreaterOrEqualSigned,
        BranchCondition::LessUnsigned,
        BranchCondition::GreaterOrEqualUnsigned,
    ] {
        for landing in [0, 8, 8192, 65536] {
            let mut bytes = [0; 8];
            let mut assembler = Assembler {
                into: &mut bytes,
                written: 0,
            };
            let transfer = assembler
                .pending_branch(Branch {
                    condition,
                    lhs: Register::A0,
                    rhs: Register::A1,
                })
                .unwrap();
            assert_eq!(transfer.patch, 4);
            assert_eq!(transfer.after, 8);
            assembler.resolve(Resolved { transfer, landing }).unwrap();
            let branch = u32::from_le_bytes(bytes[..4].try_into().unwrap());
            assert_eq!((branch >> 12) & 7, condition.funct3() ^ 1);
            assert_eq!((branch >> 15) & 31, Register::A0.bits());
            assert_eq!((branch >> 20) & 31, Register::A1.bits());
            assert_eq!(branch & 0xfe00_0f80, 4 << 8);
            let jump = u32::from_le_bytes(bytes[4..].try_into().unwrap());
            assert_eq!(jump & 0xfff, 0x6f); // JAL x0: no link register mutation.
            let immediate = ((jump >> 31) << 20)
                | (((jump >> 21) & 0x3ff) << 1)
                | (((jump >> 20) & 1) << 11)
                | (((jump >> 12) & 0xff) << 12);
            let signed = ((immediate as i32) << 11) >> 11;
            assert_eq!(i64::from(signed) + 4, landing as i64);
        }
    }
}
