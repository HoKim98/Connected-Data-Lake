//! Narrow bitwise inputs may retain high bits until their sole widening.

use polyasm_format::executable::Opcode;
use polytime_backend_jit::analysis::{Bodies, Metrics, ShapeOptions, shape_ir};
use polytime_frontend_llvm::{LlvmFrontend, options::LlvmFrontendOptions};

#[test]
fn truncation_is_deferred_only_through_one_bitwise_reader_and_widening() {
    for bits in [8, 16] {
        for (operation, opcode) in [
            ("and", Opcode::XBand32),
            ("or", Opcode::XBor32),
            ("xor", Opcode::XBxor32),
        ] {
            for (kind, before, after, truncations) in [
                ("sole", "".to_owned(), "ret i64 %wide".to_owned(), 0),
                (
                    "shared_truncation",
                    "".to_owned(),
                    format!(
                        "%other = zext i{bits} %left to i64\n\
                         %answer = add i64 %wide, %other\nret i64 %answer"
                    ),
                    1,
                ),
                (
                    "shared_bitwise",
                    "".to_owned(),
                    format!(
                        "%other = zext i{bits} %mixed to i64\n\
                         %answer = add i64 %wide, %other\nret i64 %answer"
                    ),
                    2,
                ),
                (
                    "control_reader",
                    "".to_owned(),
                    format!(
                        "%zero = icmp eq i{bits} %mixed, 0\n\
                         br i1 %zero, label %yes, label %no\n\
                         yes:\nret i64 %wide\nno:\nret i64 37"
                    ),
                    2,
                ),
                (
                    "cross_block",
                    "br label %next\nnext:\n".to_owned(),
                    "ret i64 %wide".to_owned(),
                    2,
                ),
            ] {
                let source = format!(
                    "define i64 @narrow(i64 %a, i64 %b) {{\n\
                     %left = trunc i64 %a to i{bits}\n\
                     %right = trunc i64 %b to i{bits}\n\
                     {before}\
                     %mixed = {operation} i{bits} %left, %right\n\
                     %wide = zext i{bits} %mixed to i64\n\
                     {after}\n}}\n"
                );
                let bytes = LlvmFrontend::new(LlvmFrontendOptions {
                    entry: String::new(),
                    opt_level: 0,
                    fold_immediates: false,
                    stub_unlowerable: false,
                    ..Default::default()
                })
                .image(source.as_bytes())
                .unwrap();
                let bodies = Bodies::open(&bytes).unwrap();
                let shaped = shape_ir(
                    &bodies,
                    &ShapeOptions::inert(),
                    &mut Metrics::default(),
                )
                .unwrap();
                let body = shaped
                    .bodies()
                    .iter()
                    .find(|body| shaped.name(body) == b"narrow")
                    .unwrap();
                let extension = if bits == 8 {
                    Opcode::Zext8
                } else {
                    Opcode::Zext16
                };
                let steps = shaped.window(body);
                let at = steps
                    .iter()
                    .position(|step| step.opcode == opcode)
                    .expect("the narrow bitwise operation remains");
                assert_eq!(
                    steps[..at]
                        .iter()
                        .filter(|step| step.opcode == extension)
                        .count(),
                    truncations,
                    "bits={bits}, operation={operation}, kind={kind}"
                );
                assert!(
                    steps[at + 1..].iter().any(|step| step.opcode == extension)
                );
            }
        }
    }
}
