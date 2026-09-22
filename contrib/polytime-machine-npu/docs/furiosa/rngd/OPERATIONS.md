# RNGD Vector Operation Specification

**목차**

- [1. Scope](#section-1)
- [2. Common Operand and Reduction Contracts](#section-2)
- [3. Operation Definitions](#section-3)
- [4. Lowering Constants](#section-4)
- [5. Lowering Function Contracts](#section-5)
- [6. Reference](#section-6)


<a id="section-1"></a>

## 1. Scope

각 operation은 공개 수학 표현, ALU 선택, 직접 encoder의 route/mode,
입력·출력 예 및 충돌 조건을 가진다. 소스 의미와 device mode 의미는 별개다.
수식 예의 결과를 모든 부동소수점 경계값에 일반화해서는 안 된다.
null encoder는 지원되는 호출을 정의하지 않는다는 뜻이다.

<a id="section-2"></a>

## 2. Common Operand and Reduction Contracts

### 2.1. allocation_contract

| 계약 항목 | 정의 |
| --- | --- |
| max_uses_per_alu_per_configuration | 1 |
| multiplication_choices | ["FpMul0","FpMul1","FpFma"] |
| source | furiosa-opt-std/src/engine/vector/alu.rs |
| route_and_dependency_legality | additional constraints; allocation alone does not establish a legal schedule |

### 2.2. unary_float_contract

| 계약 항목 | 정의 |
| --- | --- |
| input_subnormals | signed zero |
| output_subnormals | signed zero |
| nan_bits | 0x7fc00000 |
| sine_cosine_max_absolute_input_bits | 0x40c90fda |

### 2.3. binary_argument_modes

| 계약 항목 | 정의 |
| --- | --- |
| 00 | ["main","main"] |
| 01 | ["main","operand0"] |
| 10 | ["operand0","main"] |
| 11 | ["operand0","operand0"] |

### 2.4. ternary_argument_modes

| 계약 항목 | 정의 |
| --- | --- |
| 012 | ["main","operand0","operand1"] |
| 002 | ["main","main","operand1"] |
| 102 | ["operand0","main","operand1"] |
| 112 | ["operand0","operand0","operand1"] |
| 020 | ["main","operand1","main"] |
| 021 | ["main","operand1","operand0"] |
| 120 | ["operand0","operand1","main"] |

### 2.5. reduction_contract

| 계약 항목 | 정의 |
| --- | --- |
| intra_slice.call | vector_intra_slice_reduce::<Reduce, OutTime, OutPacket>(op) |
| intra_slice.input | Standalone Way4 stage; no group condition |
| intra_slice.output_axes | Chip/Cluster/Slice retained; reduce labelled factors from Time/Packet |
| intra_slice.broadcast | False |
| intra_slice.tag | last reduced tag, starting from zero |
| intra_slice.resource | ReduceAccTree |
| inter_slice.call | vector_inter_slice_reduce::<OutSlice, OutTime>(op) |
| inter_slice.input | Way8; either VectorInitTensor or permitted IntraFirst stage |
| inter_slice.output_axes | Chip/Cluster/Packet retained; Slice/Time factors may reduce and broadcast |
| inter_slice.broadcast | True |
| inter_slice.tag | reset to zero |
| inter_slice.state | new VE state at inter-slice output |
| mapping_rule | Reduce input factors absent from destination; extra destination factors broadcast only when permitted |
| optimizer_constraints | ["Preserve the specified reduction tree for FP32 addition and multiplication unless a numerical relaxation is explicitly part of the contract","Saturating integer addition is not associative; reassociation changes values","Wrapping i32 addition is associative modulo 2^32; routing, tags and memory effects still constrain scheduling","Infinity identities and host min/max formulas alone establish no native NaN or signed-zero policy"] |
| reassociation_examples[0].operation | i32 saturating add |
| reassociation_examples[0].inputs | [2147483647,1,-1] |
| reassociation_examples[0].left_grouped | 2147483646 |
| reassociation_examples[0].right_grouped | 2147483647 |
| reassociation_examples[1].operation | f32 add, round-to-nearest ties-to-even |
| reassociation_examples[1].inputs | [16777216.0,1.0,-16777216.0] |
| reassociation_examples[1].left_grouped | 0.0 |
| reassociation_examples[1].right_grouped | 1.0 |
| native_reduction_tree | 미정 |
| hardware_mode_encoding | 미정 |

<a id="section-3"></a>

## 3. Operation Definitions

### 3.1. LogicBinaryOpI32::BitAnd

| 항목 | 정의 |
| --- | --- |
| Parameter | 미정 |
| 소스 수식 | &#124;a, b&#124; a & b |
| Reduction identity | 미정 |
| ALU 선택 | ["LogicAnd"] |
| 의미 소스 | furiosa-opt-std/src/engine/vector/op/semantics.rs:28 |

| Encoder field | 값 |
| --- | --- |
| call | word::task_8(source, destination, word::Operation::And(rhs)) |
| arithmetic_cluster_offset | 32 |
| arithmetic_unit_offset | 40 |
| route_word | 1048582 |
| mode | 1 |
| immediate_offset | 8 |
| input_lanes | 8 |
| source | src/arch/furiosa/rngd/word.rs |

| 예제 필드 | 값 |
| --- | --- |
| inputs | [6,3] |
| expected | 2 |
| representation | numeric |

| 연산 입력 조건 | 입력 | 출력 | 자료 |
| --- | --- | --- | --- |
| And(2) | [-2147483648,-1073741825,-7,-1,0,1,1073741824,2147483647] | [0,2,0,2,0,0,0,2] | rngd-word-native.json |
| And(4294967293) | [-2147483648,-1073741825,-7,-1,0,1,1073741824,2147483647] | [-2147483648,-1073741827,-7,-3,0,1,1073741824,2147483645] | rngd-word-native.json |
| And(2147483648) | [-2147483648,-1073741825,-7,-1,0,1,1073741824,2147483647] | [-2147483648,-2147483648,-2147483648,-2147483648,0,0,0,0] | rngd-word-native.json |
| And(2147483647) | [-2147483648,-1073741825,-7,-1,0,1,1073741824,2147483647] | [0,1073741823,2147483641,2147483647,0,1,1073741824,2147483647] | rngd-word-native.json |

### 3.2. LogicBinaryOpI32::BitOr

| 항목 | 정의 |
| --- | --- |
| Parameter | 미정 |
| 소스 수식 | &#124;a, b&#124; a &#124; b |
| Reduction identity | 미정 |
| ALU 선택 | ["LogicOr"] |
| 의미 소스 | furiosa-opt-std/src/engine/vector/op/semantics.rs:30 |

| Encoder field | 값 |
| --- | --- |
| call | word::task_8(source, destination, word::Operation::Or(rhs)) |
| arithmetic_cluster_offset | 32 |
| arithmetic_unit_offset | 64 |
| route_word | 2097248 |
| mode | 1 |
| immediate_offset | 8 |
| input_lanes | 8 |
| source | src/arch/furiosa/rngd/word.rs |

| 예제 필드 | 값 |
| --- | --- |
| inputs | [6,3] |
| expected | 7 |
| representation | numeric |

| 연산 입력 조건 | 입력 | 출력 | 자료 |
| --- | --- | --- | --- |
| Or(2) | [-2147483648,-1073741825,-7,-1,0,1,1073741824,2147483647] | [-2147483646,-1073741825,-5,-1,2,3,1073741826,2147483647] | rngd-word-native.json |
| Or(4294967293) | [-2147483648,-1073741825,-7,-1,0,1,1073741824,2147483647] | [-3,-1,-3,-1,-3,-3,-3,-1] | rngd-word-native.json |
| Or(2147483648) | [-2147483648,-1073741825,-7,-1,0,1,1073741824,2147483647] | [-2147483648,-1073741825,-7,-1,-2147483648,-2147483647,-1073741824,-1] | rngd-word-native.json |
| Or(2147483647) | [-2147483648,-1073741825,-7,-1,0,1,1073741824,2147483647] | [-1,-1,-1,-1,2147483647,2147483647,2147483647,2147483647] | rngd-word-native.json |

### 3.3. LogicBinaryOpI32::BitXor

| 항목 | 정의 |
| --- | --- |
| Parameter | 미정 |
| 소스 수식 | &#124;a, b&#124; a ^ b |
| Reduction identity | 미정 |
| ALU 선택 | ["LogicXor"] |
| 의미 소스 | furiosa-opt-std/src/engine/vector/op/semantics.rs:32 |

| Encoder field | 값 |
| --- | --- |
| call | word::task_8(source, destination, word::Operation::Xor(rhs)) |
| arithmetic_cluster_offset | 32 |
| arithmetic_unit_offset | 88 |
| route_word | 3147264 |
| mode | 1 |
| immediate_offset | 8 |
| input_lanes | 8 |
| source | src/arch/furiosa/rngd/word.rs |

| 예제 필드 | 값 |
| --- | --- |
| inputs | [6,3] |
| expected | 5 |
| representation | numeric |

| 연산 입력 조건 | 입력 | 출력 | 자료 |
| --- | --- | --- | --- |
| Xor(2) | [-2147483648,-1073741825,-7,-1,0,1,1073741824,2147483647] | [-2147483646,-1073741827,-5,-3,2,3,1073741826,2147483645] | rngd-word-native.json |
| Xor(4294967293) | [-2147483648,-1073741825,-7,-1,0,1,1073741824,2147483647] | [2147483645,1073741826,4,2,-3,-4,-1073741827,-2147483646] | rngd-word-native.json |
| Xor(2147483648) | [-2147483648,-1073741825,-7,-1,0,1,1073741824,2147483647] | [0,1073741823,2147483641,2147483647,-2147483648,-2147483647,-1073741824,-1] | rngd-word-native.json |
| Xor(2147483647) | [-2147483648,-1073741825,-7,-1,0,1,1073741824,2147483647] | [-1,-1073741824,-2147483642,-2147483648,2147483647,2147483646,1073741823,0] | rngd-word-native.json |

### 3.4. LogicBinaryOpI32::LeftShift

| 항목 | 정의 |
| --- | --- |
| Parameter | 미정 |
| 소스 수식 | &#124;a, b&#124; a << (b as u32) |
| Reduction identity | 미정 |
| ALU 선택 | ["LogicLshift"] |
| 의미 소스 | furiosa-opt-std/src/engine/vector/op/semantics.rs:34 |

| Encoder field | 값 |
| --- | --- |
| call | word::task_8(source, destination, word::Operation::LeftShift(rhs)) |
| arithmetic_cluster_offset | 32 |
| arithmetic_unit_offset | 112 |
| route_word | 4218880 |
| mode | 1 |
| immediate_offset | 8 |
| input_lanes | 8 |
| source | src/arch/furiosa/rngd/word.rs |

| 예제 필드 | 값 |
| --- | --- |
| inputs | [6,3] |
| expected | 48 |
| representation | numeric |

| 연산 입력 조건 | 입력 | 출력 | 자료 |
| --- | --- | --- | --- |
| LeftShift(0) | [-2147483648,-1073741825,-7,-1,0,1,1073741824,2147483647] | [-2147483648,-1073741825,-7,-1,0,1,1073741824,2147483647] | rngd-word-native.json |
| LeftShift(2) | [-2147483648,-1073741825,-7,-1,0,1,1073741824,2147483647] | [0,-4,-28,-4,0,4,0,-4] | rngd-word-native.json |
| LeftShift(31) | [-2147483648,-1073741825,-7,-1,0,1,1073741824,2147483647] | [0,-2147483648,-2147483648,-2147483648,0,-2147483648,0,-2147483648] | rngd-word-native.json |

### 3.5. LogicBinaryOpI32::LogicRightShift

| 항목 | 정의 |
| --- | --- |
| Parameter | 미정 |
| 소스 수식 | &#124;a, b&#124; ((a as u32) >> (b as u32)) as i32 |
| Reduction identity | 미정 |
| ALU 선택 | ["LogicRshift"] |
| 의미 소스 | furiosa-opt-std/src/engine/vector/op/semantics.rs:36 |

| Encoder field | 값 |
| --- | --- |
| call | word::task_8(source, destination, word::Operation::LogicalRightShift(rhs)) |
| arithmetic_cluster_offset | 32 |
| arithmetic_unit_offset | 136 |
| route_word | 5636096 |
| mode | 1 |
| immediate_offset | 8 |
| input_lanes | 8 |
| source | src/arch/furiosa/rngd/word.rs |

| 예제 필드 | 값 |
| --- | --- |
| inputs | [6,3] |
| expected | 0 |
| representation | numeric |

| 연산 입력 조건 | 입력 | 출력 | 자료 |
| --- | --- | --- | --- |
| LogicalRightShift(0) | [-2147483648,-1073741825,-7,-1,0,1,1073741824,2147483647] | [-2147483648,-1073741825,-7,-1,0,1,1073741824,2147483647] | rngd-word-native.json |
| LogicalRightShift(2) | [-2147483648,-1073741825,-7,-1,0,1,1073741824,2147483647] | [536870912,805306367,1073741822,1073741823,0,0,268435456,536870911] | rngd-word-native.json |
| LogicalRightShift(31) | [-2147483648,-1073741825,-7,-1,0,1,1073741824,2147483647] | [1,1,1,1,0,0,0,0] | rngd-word-native.json |

### 3.6. LogicBinaryOpI32::ArithRightShift

| 항목 | 정의 |
| --- | --- |
| Parameter | 미정 |
| 소스 수식 | &#124;a, b&#124; a >> (b as u32) |
| Reduction identity | 미정 |
| ALU 선택 | ["LogicRshift"] |
| 의미 소스 | furiosa-opt-std/src/engine/vector/op/semantics.rs:38 |

| Encoder field | 값 |
| --- | --- |
| call | word::task_8(source, destination, word::Operation::ArithmeticRightShift(rhs)) |
| arithmetic_cluster_offset | 32 |
| arithmetic_unit_offset | 136 |
| route_word | 5636096 |
| mode | 2 |
| immediate_offset | 8 |
| input_lanes | 8 |
| source | src/arch/furiosa/rngd/word.rs |

| 예제 필드 | 값 |
| --- | --- |
| inputs | [6,3] |
| expected | 0 |
| representation | numeric |

| 연산 입력 조건 | 입력 | 출력 | 자료 |
| --- | --- | --- | --- |
| ArithmeticRightShift(0) | [-2147483648,-1073741825,-7,-1,0,1,1073741824,2147483647] | [-2147483648,-1073741825,-7,-1,0,1,1073741824,2147483647] | rngd-word-native.json |
| ArithmeticRightShift(2) | [-2147483648,-1073741825,-7,-1,0,1,1073741824,2147483647] | [-536870912,-268435457,-2,-1,0,0,268435456,536870911] | rngd-word-native.json |
| ArithmeticRightShift(31) | [-2147483648,-1073741825,-7,-1,0,1,1073741824,2147483647] | [-1,-1,-1,-1,0,0,0,0] | rngd-word-native.json |

### 3.7. LogicBinaryOpF32::BitAnd

| 항목 | 정의 |
| --- | --- |
| Parameter | 미정 |
| 소스 수식 | &#124;a, b&#124; f32::from_bits(a.to_bits() & b.to_bits()) |
| Reduction identity | 미정 |
| ALU 선택 | ["LogicAnd"] |
| 의미 소스 | furiosa-opt-std/src/engine/vector/op/semantics.rs:72 |

| Encoder field | 값 |
| --- | --- |
| call | word::task_8(source, destination, word::Operation::And(rhs)) |
| arithmetic_cluster_offset | 32 |
| arithmetic_unit_offset | 40 |
| route_word | 1048582 |
| mode | 1 |
| immediate_offset | 8 |
| input_lanes | 8 |
| source | src/arch/furiosa/rngd/word.rs |

| 예제 필드 | 값 |
| --- | --- |
| inputs | ["0x3f800000","0xbf800000"] |
| expected | 0x3f800000 |
| representation | IEEE754 binary32 bits |

### 3.8. LogicBinaryOpF32::BitOr

| 항목 | 정의 |
| --- | --- |
| Parameter | 미정 |
| 소스 수식 | &#124;a, b&#124; f32::from_bits(a.to_bits() &#124; b.to_bits()) |
| Reduction identity | 미정 |
| ALU 선택 | ["LogicOr"] |
| 의미 소스 | furiosa-opt-std/src/engine/vector/op/semantics.rs:74 |

| Encoder field | 값 |
| --- | --- |
| call | word::task_8(source, destination, word::Operation::Or(rhs)) |
| arithmetic_cluster_offset | 32 |
| arithmetic_unit_offset | 64 |
| route_word | 2097248 |
| mode | 1 |
| immediate_offset | 8 |
| input_lanes | 8 |
| source | src/arch/furiosa/rngd/word.rs |

| 예제 필드 | 값 |
| --- | --- |
| inputs | ["0x3f800000","0xbf800000"] |
| expected | 0xbf800000 |
| representation | IEEE754 binary32 bits |

### 3.9. LogicBinaryOpF32::BitXor

| 항목 | 정의 |
| --- | --- |
| Parameter | 미정 |
| 소스 수식 | &#124;a, b&#124; f32::from_bits(a.to_bits() ^ b.to_bits()) |
| Reduction identity | 미정 |
| ALU 선택 | ["LogicXor"] |
| 의미 소스 | furiosa-opt-std/src/engine/vector/op/semantics.rs:76 |

| Encoder field | 값 |
| --- | --- |
| call | word::task_8(source, destination, word::Operation::Xor(rhs)) |
| arithmetic_cluster_offset | 32 |
| arithmetic_unit_offset | 88 |
| route_word | 3147264 |
| mode | 1 |
| immediate_offset | 8 |
| input_lanes | 8 |
| source | src/arch/furiosa/rngd/word.rs |

| 예제 필드 | 값 |
| --- | --- |
| inputs | ["0x3f800000","0xbf800000"] |
| expected | 0x80000000 |
| representation | IEEE754 binary32 bits |

### 3.10. FxpBinaryOp::AddFxp

| 항목 | 정의 |
| --- | --- |
| Parameter | 미정 |
| 소스 수식 | &#124;a, b&#124; a.wrapping_add(b) |
| Reduction identity | 미정 |
| ALU 선택 | ["FxpAdd"] |
| 의미 소스 | furiosa-opt-std/src/engine/vector/op/semantics.rs:109 |

| Encoder field | 값 |
| --- | --- |
| call | word::task_8(source, destination, word::Operation::Add(rhs)) |
| arithmetic_cluster_offset | 160 |
| arithmetic_unit_offset | 168 |
| route_word | 65541 |
| mode | 1 |
| immediate_offset | 8 |
| input_lanes | 8 |
| source | src/arch/furiosa/rngd/word.rs |

| 예제 필드 | 값 |
| --- | --- |
| inputs | [6,2] |
| expected | 8 |
| representation | numeric |

### 3.11. FxpBinaryOp::AddFxpSat

| 항목 | 정의 |
| --- | --- |
| Parameter | 미정 |
| 소스 수식 | &#124;a, b&#124; a.saturating_add(b) |
| Reduction identity | 미정 |
| ALU 선택 | ["FxpAdd"] |
| 의미 소스 | furiosa-opt-std/src/engine/vector/op/semantics.rs:111 |

| Encoder field | 값 |
| --- | --- |
| call | word::task_8(source, destination, word::Operation::SaturatingAdd(rhs)) |
| arithmetic_cluster_offset | 160 |
| arithmetic_unit_offset | 168 |
| route_word | 65541 |
| mode | 2 |
| immediate_offset | 8 |
| input_lanes | 8 |
| source | src/arch/furiosa/rngd/word.rs |

| 예제 필드 | 값 |
| --- | --- |
| inputs | [6,2] |
| expected | 8 |
| representation | numeric |

| 연산 입력 조건 | 입력 | 출력 | 자료 |
| --- | --- | --- | --- |
| SaturatingAdd(2) | [-2147483648,-1073741825,-7,-1,0,1,1073741824,2147483647] | [-2147483646,-1073741823,-5,1,2,3,1073741826,2147483647] | rngd-word-native.json |
| SaturatingAdd(-3) | [-2147483648,-1073741825,-7,-1,0,1,1073741824,2147483647] | [-2147483648,-1073741828,-10,-4,-3,-2,1073741821,2147483644] | rngd-word-native.json |
| SaturatingAdd(-2147483648) | [-2147483648,-1073741825,-7,-1,0,1,1073741824,2147483647] | [-2147483648,-2147483648,-2147483648,-2147483648,-2147483648,-2147483647,-1073741824,-1] | rngd-word-native.json |
| SaturatingAdd(2147483647) | [-2147483648,-1073741825,-7,-1,0,1,1073741824,2147483647] | [-1,1073741822,2147483640,2147483646,2147483647,2147483647,2147483647,2147483647] | rngd-word-native.json |

### 3.12. FxpBinaryOp::SubFxp

| 항목 | 정의 |
| --- | --- |
| Parameter | 미정 |
| 소스 수식 | &#124;a, b&#124; a.wrapping_sub(b) |
| Reduction identity | 미정 |
| ALU 선택 | ["FxpAdd"] |
| 의미 소스 | furiosa-opt-std/src/engine/vector/op/semantics.rs:113 |

| Encoder field | 값 |
| --- | --- |
| call | word::task_8(source, destination, word::Operation::Subtract(rhs)) |
| arithmetic_cluster_offset | 160 |
| arithmetic_unit_offset | 168 |
| route_word | 65541 |
| mode | 3 |
| immediate_offset | 8 |
| input_lanes | 8 |
| source | src/arch/furiosa/rngd/word.rs |

| 예제 필드 | 값 |
| --- | --- |
| inputs | [6,2] |
| expected | 4 |
| representation | numeric |

| 연산 입력 조건 | 입력 | 출력 | 자료 |
| --- | --- | --- | --- |
| Subtract(2) | [-2147483648,-1073741825,-7,-1,0,1,1073741824,2147483647] | [2147483646,-1073741827,-9,-3,-2,-1,1073741822,2147483645] | rngd-word-native.json |
| Subtract(-3) | [-2147483648,-1073741825,-7,-1,0,1,1073741824,2147483647] | [-2147483645,-1073741822,-4,2,3,4,1073741827,-2147483646] | rngd-word-native.json |
| Subtract(-2147483648) | [-2147483648,-1073741825,-7,-1,0,1,1073741824,2147483647] | [0,1073741823,2147483641,2147483647,-2147483648,-2147483647,-1073741824,-1] | rngd-word-native.json |
| Subtract(2147483647) | [-2147483648,-1073741825,-7,-1,0,1,1073741824,2147483647] | [1,1073741824,2147483642,-2147483648,-2147483647,-2147483646,-1073741823,0] | rngd-word-native.json |

### 3.13. FxpBinaryOp::SubFxpSat

| 항목 | 정의 |
| --- | --- |
| Parameter | 미정 |
| 소스 수식 | &#124;a, b&#124; a.saturating_sub(b) |
| Reduction identity | 미정 |
| ALU 선택 | ["FxpAdd"] |
| 의미 소스 | furiosa-opt-std/src/engine/vector/op/semantics.rs:115 |

| Encoder field | 값 |
| --- | --- |
| call | word::task_8(source, destination, word::Operation::SaturatingSubtract(rhs)) |
| arithmetic_cluster_offset | 160 |
| arithmetic_unit_offset | 168 |
| route_word | 65541 |
| mode | 4 |
| immediate_offset | 8 |
| input_lanes | 8 |
| source | src/arch/furiosa/rngd/word.rs |

| 예제 필드 | 값 |
| --- | --- |
| inputs | [6,2] |
| expected | 4 |
| representation | numeric |

| 연산 입력 조건 | 입력 | 출력 | 자료 |
| --- | --- | --- | --- |
| SaturatingSubtract(2) | [-2147483648,-1073741825,-7,-1,0,1,1073741824,2147483647] | [-2147483648,-1073741827,-9,-3,-2,-1,1073741822,2147483645] | rngd-word-native.json |
| SaturatingSubtract(-3) | [-2147483648,-1073741825,-7,-1,0,1,1073741824,2147483647] | [-2147483645,-1073741822,-4,2,3,4,1073741827,2147483647] | rngd-word-native.json |
| SaturatingSubtract(-2147483648) | [-2147483648,-1073741825,-7,-1,0,1,1073741824,2147483647] | [0,1073741823,2147483641,2147483647,2147483647,2147483647,2147483647,2147483647] | rngd-word-native.json |
| SaturatingSubtract(2147483647) | [-2147483648,-1073741825,-7,-1,0,1,1073741824,2147483647] | [-2147483648,-2147483648,-2147483648,-2147483648,-2147483647,-2147483646,-1073741823,0] | rngd-word-native.json |

### 3.14. FxpBinaryOp::LeftShift

| 항목 | 정의 |
| --- | --- |
| Parameter | 미정 |
| 소스 수식 | &#124;a, b&#124; a << (b as u32) |
| Reduction identity | 미정 |
| ALU 선택 | ["FxpLshift"] |
| 의미 소스 | furiosa-opt-std/src/engine/vector/op/semantics.rs:117 |

| Encoder field | 값 |
| --- | --- |
| call | word::task_8(source, destination, word::Operation::FxpLeftShift(rhs)) |
| arithmetic_cluster_offset | 160 |
| arithmetic_unit_offset | 192 |
| route_word | 131152 |
| mode | 2 |
| immediate_offset | 8 |
| input_lanes | 8 |
| source | src/arch/furiosa/rngd/word.rs |

| 예제 필드 | 값 |
| --- | --- |
| inputs | [6,2] |
| expected | 24 |
| representation | numeric |

### 3.15. FxpBinaryOp::LeftShiftSat

| 항목 | 정의 |
| --- | --- |
| Parameter | 미정 |
| 소스 수식 | &#124;a, b&#124; a.saturating_mul(1 << (b as u32)) |
| Reduction identity | 미정 |
| ALU 선택 | ["FxpLshift"] |
| 의미 소스 | furiosa-opt-std/src/engine/vector/op/semantics.rs:119 |

| Encoder field | 값 |
| --- | --- |
| call | word::task_8(source, destination, word::Operation::SaturatingLeftShift(rhs)) |
| arithmetic_cluster_offset | 160 |
| arithmetic_unit_offset | 192 |
| route_word | 131152 |
| mode | 1 |
| immediate_offset | 8 |
| input_lanes | 8 |
| source | src/arch/furiosa/rngd/word.rs |

| 예제 필드 | 값 |
| --- | --- |
| inputs | [6,2] |
| expected | 24 |
| representation | numeric |

| 연산 입력 조건 | 입력 | 출력 | 자료 |
| --- | --- | --- | --- |
| SaturatingLeftShift(0) | [-2147483648,-1073741825,-7,-1,0,1,1073741824,2147483647] | [-2147483648,-1073741825,-7,-1,0,1,1073741824,2147483647] | rngd-word-native.json |
| SaturatingLeftShift(2) | [-2147483648,-1073741825,-7,-1,0,1,1073741824,2147483647] | [-2147483648,-2147483648,-28,-4,0,4,2147483647,2147483647] | rngd-word-native.json |
| SaturatingLeftShift(31) | [-2147483648,-1073741825,-7,-1,0,1,1073741824,2147483647] | [-2147483648,-2147483648,-2147483648,-2147483648,0,2147483647,2147483647,2147483647] | rngd-word-native.json |

#### 수치 계약 불일치

| 항목 | 값 |
| --- | --- |
| inputs | [1,31] |
| public_semantic_result | -2147483648 |
| recorded_native_result | 2147483647 |
| receipt | rngd-word-native.json |
| receipt_sha256 | fe4b964752c3d5b6d1cd626610360d4fb2676fdb9e465da940cd2b81d6425f73 |
| conclusion | The public i32 multiplication formula uses a negative factor at shift 31 |
| resolution | The direct encoder and VM use signed saturation of a widened left shift, matching the recorded native result |

### 3.16. FxpBinaryOp::MulFxp

| 항목 | 정의 |
| --- | --- |
| Parameter | 미정 |
| 소스 수식 | &#124;a, b&#124; { if a == i32::MIN && b == i32::MIN { i32::MAX } else { let product = i64::from(a) * i64::from(b); (((product >> 30) + 1) >> 1) as i32 } } |
| Reduction identity | 미정 |
| ALU 선택 | ["FxpMul"] |
| 의미 소스 | furiosa-opt-std/src/engine/vector/op/semantics.rs:121 |

| Encoder field | 값 |
| --- | --- |
| call | word::task_8(source, destination, word::Operation::FixedPointMultiply(rhs)) |
| arithmetic_cluster_offset | 160 |
| arithmetic_unit_offset | 216 |
| route_word | 197888 |
| mode | 1 |
| immediate_offset | 8 |
| input_lanes | 8 |
| source | src/arch/furiosa/rngd/word.rs |

| 예제 필드 | 값 |
| --- | --- |
| inputs | [1073741824,1073741824] |
| expected | 536870912 |
| representation | numeric |

### 3.17. FxpBinaryOp::MulInt

| 항목 | 정의 |
| --- | --- |
| Parameter | 미정 |
| 소스 수식 | &#124;a, b&#124; a.wrapping_mul(b) |
| Reduction identity | 미정 |
| ALU 선택 | ["FxpMul"] |
| 의미 소스 | furiosa-opt-std/src/engine/vector/op/semantics.rs:123 |

| Encoder field | 값 |
| --- | --- |
| call | word::task_8(source, destination, word::Operation::Multiply(rhs)) |
| arithmetic_cluster_offset | 160 |
| arithmetic_unit_offset | 216 |
| route_word | 197888 |
| mode | 2 |
| immediate_offset | 8 |
| input_lanes | 8 |
| source | src/arch/furiosa/rngd/word.rs |

| 예제 필드 | 값 |
| --- | --- |
| inputs | [6,2] |
| expected | 12 |
| representation | numeric |

### 3.18. FxpBinaryOp::LogicRightShift

| 항목 | 정의 |
| --- | --- |
| Parameter | 미정 |
| 소스 수식 | &#124;a, b&#124; ((a as u32) >> (b as u32)) as i32 |
| Reduction identity | 미정 |
| ALU 선택 | ["FxpRshift"] |
| 의미 소스 | furiosa-opt-std/src/engine/vector/op/semantics.rs:125 |

| Encoder field | 값 |
| --- | --- |
| call | word::task_8(source, destination, word::Operation::FxpLogicalRightShift(rhs)) |
| arithmetic_cluster_offset | 160 |
| arithmetic_unit_offset | 240 |
| route_word | 282624 |
| mode | 3 |
| immediate_offset | 8 |
| input_lanes | 8 |
| source | src/arch/furiosa/rngd/word.rs |

| 예제 필드 | 값 |
| --- | --- |
| inputs | [6,2] |
| expected | 1 |
| representation | numeric |

### 3.19. FxpBinaryOp::ArithRightShift

| 항목 | 정의 |
| --- | --- |
| Parameter | 미정 |
| 소스 수식 | &#124;a, b&#124; a >> (b as u32) |
| Reduction identity | 미정 |
| ALU 선택 | ["FxpRshift"] |
| 의미 소스 | furiosa-opt-std/src/engine/vector/op/semantics.rs:127 |

| Encoder field | 값 |
| --- | --- |
| call | word::task_8(source, destination, word::Operation::FxpArithmeticRightShift(rhs)) |
| arithmetic_cluster_offset | 160 |
| arithmetic_unit_offset | 240 |
| route_word | 282624 |
| mode | 2 |
| immediate_offset | 8 |
| input_lanes | 8 |
| source | src/arch/furiosa/rngd/word.rs |

| 예제 필드 | 값 |
| --- | --- |
| inputs | [6,2] |
| expected | 1 |
| representation | numeric |

### 3.20. FxpBinaryOp::ArithRightShiftRound

| 항목 | 정의 |
| --- | --- |
| Parameter | 미정 |
| 소스 수식 | rounding_divide_by_pot |
| Reduction identity | 미정 |
| ALU 선택 | ["FxpRshift"] |
| 의미 소스 | furiosa-opt-std/src/engine/vector/op/semantics.rs:129 |

| Encoder field | 값 |
| --- | --- |
| call | word::task_8(source, destination, word::Operation::RoundedArithmeticRightShift(rhs)) |
| arithmetic_cluster_offset | 160 |
| arithmetic_unit_offset | 240 |
| route_word | 282624 |
| mode | 1 |
| immediate_offset | 8 |
| input_lanes | 8 |
| source | src/arch/furiosa/rngd/word.rs |

| 예제 필드 | 값 |
| --- | --- |
| inputs | [6,2] |
| expected | 2 |
| representation | numeric |

### 3.21. FpUnaryOp::Exp

| 항목 | 정의 |
| --- | --- |
| Parameter | 미정 |
| 소스 수식 | exp |
| Reduction identity | 미정 |
| ALU 선택 | ["FpExp"] |
| 의미 소스 | furiosa-opt-std/src/engine/vector/op/semantics.rs:171 |

| Encoder field | 값 |
| --- | --- |
| call | float::task_4(source, destination, float::Operation::Exp) |
| arithmetic_cluster_offset | 264 |
| arithmetic_unit_offset | 328 |
| mode | 1 |
| route_word | 3147264 |
| immediate_offset | 미정 |
| input_lanes | 4 |
| source | src/arch/furiosa/rngd/float.rs |

| 예제 필드 | 값 |
| --- | --- |
| inputs | [0.0] |
| expected | 1.0 |
| representation | numeric |

### 3.22. FpUnaryOp::NegExp

| 항목 | 정의 |
| --- | --- |
| Parameter | 미정 |
| 소스 수식 | neg_exp |
| Reduction identity | 미정 |
| ALU 선택 | ["FpExp"] |
| 의미 소스 | furiosa-opt-std/src/engine/vector/op/semantics.rs:173 |

| Encoder field | 값 |
| --- | --- |
| call | float::task_4(source, destination, float::Operation::NegExp) |
| arithmetic_cluster_offset | 264 |
| arithmetic_unit_offset | 328 |
| mode | 2 |
| route_word | 3147264 |
| immediate_offset | 미정 |
| input_lanes | 4 |
| source | src/arch/furiosa/rngd/float.rs |

| 예제 필드 | 값 |
| --- | --- |
| inputs | [0.0] |
| expected | 1.0 |
| representation | numeric |

### 3.23. FpUnaryOp::Sqrt

| 항목 | 정의 |
| --- | --- |
| Parameter | 미정 |
| 소스 수식 | sqrt |
| Reduction identity | 미정 |
| ALU 선택 | ["FpFpu"] |
| 의미 소스 | furiosa-opt-std/src/engine/vector/op/semantics.rs:175 |

| Encoder field | 값 |
| --- | --- |
| call | float::task_4(source, destination, float::Operation::Sqrt) |
| arithmetic_cluster_offset | 264 |
| arithmetic_unit_offset | 304 |
| mode | 2 |
| route_word | 2097248 |
| immediate_offset | 미정 |
| input_lanes | 4 |
| source | src/arch/furiosa/rngd/float.rs |

| 예제 필드 | 값 |
| --- | --- |
| inputs | [4.0] |
| expected | 2.0 |
| representation | numeric |

### 3.24. FpUnaryOp::Tanh

| 항목 | 정의 |
| --- | --- |
| Parameter | 미정 |
| 소스 수식 | tanh |
| Reduction identity | 미정 |
| ALU 선택 | ["FpFpu"] |
| 의미 소스 | furiosa-opt-std/src/engine/vector/op/semantics.rs:177 |

| Encoder field | 값 |
| --- | --- |
| call | float::task_4(source, destination, float::Operation::Tanh) |
| arithmetic_cluster_offset | 264 |
| arithmetic_unit_offset | 304 |
| mode | 5 |
| route_word | 2097248 |
| immediate_offset | 미정 |
| input_lanes | 4 |
| source | src/arch/furiosa/rngd/float.rs |

| 예제 필드 | 값 |
| --- | --- |
| inputs | [0.0] |
| expected | 0.0 |
| representation | numeric |

### 3.25. FpUnaryOp::Sigmoid

| 항목 | 정의 |
| --- | --- |
| Parameter | 미정 |
| 소스 수식 | sigmoid |
| Reduction identity | 미정 |
| ALU 선택 | ["FpFpu"] |
| 의미 소스 | furiosa-opt-std/src/engine/vector/op/semantics.rs:179 |

| Encoder field | 값 |
| --- | --- |
| call | float::task_4(source, destination, float::Operation::Sigmoid) |
| arithmetic_cluster_offset | 264 |
| arithmetic_unit_offset | 304 |
| mode | 6 |
| route_word | 2097248 |
| immediate_offset | 미정 |
| input_lanes | 4 |
| source | src/arch/furiosa/rngd/float.rs |

| 예제 필드 | 값 |
| --- | --- |
| inputs | [0.0] |
| expected | 0.5 |
| representation | numeric |

### 3.26. FpUnaryOp::Erf

| 항목 | 정의 |
| --- | --- |
| Parameter | 미정 |
| 소스 수식 | erf |
| Reduction identity | 미정 |
| ALU 선택 | ["FpFpu"] |
| 의미 소스 | furiosa-opt-std/src/engine/vector/op/semantics.rs:181 |

| Encoder field | 값 |
| --- | --- |
| call | float::task_4(source, destination, float::Operation::Erf) |
| arithmetic_cluster_offset | 264 |
| arithmetic_unit_offset | 304 |
| mode | 7 |
| route_word | 2097248 |
| immediate_offset | 미정 |
| input_lanes | 4 |
| source | src/arch/furiosa/rngd/float.rs |

| 예제 필드 | 값 |
| --- | --- |
| inputs | [0.0] |
| expected | 0.0 |
| representation | numeric |

### 3.27. FpUnaryOp::Log

| 항목 | 정의 |
| --- | --- |
| Parameter | 미정 |
| 소스 수식 | log |
| Reduction identity | 미정 |
| ALU 선택 | ["FpFpu"] |
| 의미 소스 | furiosa-opt-std/src/engine/vector/op/semantics.rs:183 |

| Encoder field | 값 |
| --- | --- |
| call | float::task_4(source, destination, float::Operation::Log) |
| arithmetic_cluster_offset | 264 |
| arithmetic_unit_offset | 304 |
| mode | 8 |
| route_word | 2097248 |
| immediate_offset | 미정 |
| input_lanes | 4 |
| source | src/arch/furiosa/rngd/float.rs |

| 예제 필드 | 값 |
| --- | --- |
| inputs | [1.0] |
| expected | 0.0 |
| representation | numeric |

### 3.28. FpUnaryOp::Sin

| 항목 | 정의 |
| --- | --- |
| Parameter | 미정 |
| 소스 수식 | sin |
| Reduction identity | 미정 |
| ALU 선택 | ["FpFpu"] |
| 의미 소스 | furiosa-opt-std/src/engine/vector/op/semantics.rs:185 |

| Encoder field | 값 |
| --- | --- |
| call | float::task_4(source, destination, float::Operation::Sin) |
| arithmetic_cluster_offset | 264 |
| arithmetic_unit_offset | 304 |
| mode | 9 |
| route_word | 2097248 |
| immediate_offset | 미정 |
| input_lanes | 4 |
| source | src/arch/furiosa/rngd/float.rs |

| 예제 필드 | 값 |
| --- | --- |
| inputs | [0.0] |
| expected | 0.0 |
| representation | numeric |

### 3.29. FpUnaryOp::Cos

| 항목 | 정의 |
| --- | --- |
| Parameter | 미정 |
| 소스 수식 | cos |
| Reduction identity | 미정 |
| ALU 선택 | ["FpFpu"] |
| 의미 소스 | furiosa-opt-std/src/engine/vector/op/semantics.rs:187 |

| Encoder field | 값 |
| --- | --- |
| call | float::task_4(source, destination, float::Operation::Cos) |
| arithmetic_cluster_offset | 264 |
| arithmetic_unit_offset | 304 |
| mode | 10 |
| route_word | 2097248 |
| immediate_offset | 미정 |
| input_lanes | 4 |
| source | src/arch/furiosa/rngd/float.rs |

| 예제 필드 | 값 |
| --- | --- |
| inputs | [0.0] |
| expected | 1.0 |
| representation | numeric |

### 3.30. FpBinaryOp::AddF

| 항목 | 정의 |
| --- | --- |
| Parameter | 미정 |
| 소스 수식 | &#124;a, b&#124; a + b |
| Reduction identity | 미정 |
| ALU 선택 | ["FpFma"] |
| 의미 소스 | furiosa-opt-std/src/engine/vector/op/semantics.rs:221 |

| Encoder field | 값 |
| --- | --- |
| call | float::task_4(source, destination, float::Operation::Add(rhs)) |
| arithmetic_cluster_offset | 264 |
| arithmetic_unit_offset | 272 |
| mode | 1 |
| route_word | 1048582 |
| immediate_offset | 8 |
| input_lanes | 4 |
| source | src/arch/furiosa/rngd/float.rs |

| 예제 필드 | 값 |
| --- | --- |
| inputs | [6.0,2.0] |
| expected | 8.0 |
| representation | numeric |

### 3.31. FpBinaryOp::SubF

| 항목 | 정의 |
| --- | --- |
| Parameter | 미정 |
| 소스 수식 | &#124;a, b&#124; a - b |
| Reduction identity | 미정 |
| ALU 선택 | ["FpFma"] |
| 의미 소스 | furiosa-opt-std/src/engine/vector/op/semantics.rs:223 |

| Encoder field | 값 |
| --- | --- |
| call | float::task_4(source, destination, float::Operation::Subtract(rhs)) |
| arithmetic_cluster_offset | 264 |
| arithmetic_unit_offset | 272 |
| mode | 2 |
| route_word | 1048582 |
| immediate_offset | 8 |
| input_lanes | 4 |
| source | src/arch/furiosa/rngd/float.rs |

| 예제 필드 | 값 |
| --- | --- |
| inputs | [6.0,2.0] |
| expected | 4.0 |
| representation | numeric |

### 3.32. FpBinaryOp::MulF

| 항목 | 정의 |
| --- | --- |
| Parameter | FpMulAlu |
| 소스 수식 | &#124;a, b&#124; a * b |
| Reduction identity | 미정 |
| ALU 선택 | ["FpMul0","FpMul1","FpFma"] |
| 의미 소스 | furiosa-opt-std/src/engine/vector/op/semantics.rs:225 |

| Encoder field | 값 |
| --- | --- |
| call | float::task_4(source, destination, float::Operation::Multiply(rhs)) |
| arithmetic_cluster_offset | 264 |
| arithmetic_unit_offset | 336 |
| mode | 1 |
| route_word | 4218880 |
| immediate_offset | 8 |
| input_lanes | 4 |
| source | src/arch/furiosa/rngd/float.rs |
| alternative_encoders[0].call | float::task_4(source, destination, float::Operation::MultiplySecond(rhs)) |
| alternative_encoders[0].arithmetic_cluster_offset | 264 |
| alternative_encoders[0].arithmetic_unit_offset | 360 |
| alternative_encoders[0].mode | 1 |
| alternative_encoders[0].route_word | 5636096 |
| alternative_encoders[0].immediate_offset | 8 |
| alternative_encoders[0].input_lanes | 4 |
| alternative_encoders[0].source | src/arch/furiosa/rngd/float.rs |
| alternative_encoders[1].call | float::task_4(source, destination, float::Operation::MultiplyOnFma(rhs)) |
| alternative_encoders[1].arithmetic_cluster_offset | 264 |
| alternative_encoders[1].arithmetic_unit_offset | 272 |
| alternative_encoders[1].mode | 3 |
| alternative_encoders[1].route_word | 1048582 |
| alternative_encoders[1].immediate_offset | 8 |
| alternative_encoders[1].input_lanes | 4 |
| alternative_encoders[1].source | src/arch/furiosa/rngd/float.rs |

| 예제 필드 | 값 |
| --- | --- |
| inputs | [6.0,2.0] |
| expected | 12.0 |
| representation | numeric |

### 3.33. FpBinaryOp::DivF

| 항목 | 정의 |
| --- | --- |
| Parameter | 미정 |
| 소스 수식 | &#124;a, b&#124; a / b |
| Reduction identity | 미정 |
| ALU 선택 | ["FpFpu"] |
| 의미 소스 | furiosa-opt-std/src/engine/vector/op/semantics.rs:227 |

| Encoder field | 값 |
| --- | --- |
| call | float::task_4(source, destination, float::Operation::Divide(rhs)) |
| arithmetic_cluster_offset | 264 |
| arithmetic_unit_offset | 304 |
| mode | 1 |
| route_word | 2097248 |
| immediate_offset | 8 |
| input_lanes | 4 |
| source | src/arch/furiosa/rngd/float.rs |

| 예제 필드 | 값 |
| --- | --- |
| inputs | [6.0,2.0] |
| expected | 3.0 |
| representation | numeric |

### 3.34. FpTernaryOp::FmaF

| 항목 | 정의 |
| --- | --- |
| Parameter | 미정 |
| 소스 수식 | &#124;a, b, c&#124; a.mul_add(b, c) |
| Reduction identity | 미정 |
| ALU 선택 | ["FpFma"] |
| 의미 소스 | furiosa-opt-std/src/engine/vector/op/semantics.rs:246 |

| Encoder field | 값 |
| --- | --- |
| call | float::task_4(source, destination, float::Operation::MultiplyAdd { multiplier, bias }) |
| arithmetic_cluster_offset | 264 |
| arithmetic_unit_offset | 272 |
| route_word | 1048582 |
| mode | 4 |
| multiplier_offset | 8 |
| bias_offset | 20 |
| input_lanes | 4 |
| source | src/arch/furiosa/rngd/float.rs |

| 예제 필드 | 값 |
| --- | --- |
| inputs | [2.0,3.0,4.0] |
| expected | 10.0 |
| representation | numeric |

### 3.35. IntraSliceReduceOpI32::AddSat

| 항목 | 정의 |
| --- | --- |
| Parameter | 미정 |
| 소스 수식 | &#124;a, b&#124; a.saturating_add(b) |
| Reduction identity | 0 |
| ALU 선택 | ["ReduceAccTree"] |
| 의미 소스 | furiosa-opt-std/src/engine/vector/op/semantics.rs:273 |

직접 encoder 매핑: 미정.

| 예제 필드 | 값 |
| --- | --- |
| inputs | [2,3] |
| expected | 5 |
| representation | numeric |

### 3.36. IntraSliceReduceOpI32::Max

| 항목 | 정의 |
| --- | --- |
| Parameter | 미정 |
| 소스 수식 | &#124;a, b&#124; a.max(b) |
| Reduction identity | i32::MIN |
| ALU 선택 | ["ReduceAccTree"] |
| 의미 소스 | furiosa-opt-std/src/engine/vector/op/semantics.rs:275 |

직접 encoder 매핑: 미정.

| 예제 필드 | 값 |
| --- | --- |
| inputs | [2,3] |
| expected | 3 |
| representation | numeric |

### 3.37. IntraSliceReduceOpI32::Min

| 항목 | 정의 |
| --- | --- |
| Parameter | 미정 |
| 소스 수식 | &#124;a, b&#124; a.min(b) |
| Reduction identity | i32::MAX |
| ALU 선택 | ["ReduceAccTree"] |
| 의미 소스 | furiosa-opt-std/src/engine/vector/op/semantics.rs:277 |

직접 encoder 매핑: 미정.

| 예제 필드 | 값 |
| --- | --- |
| inputs | [2,3] |
| expected | 2 |
| representation | numeric |

### 3.38. IntraSliceReduceOpF32::Add

| 항목 | 정의 |
| --- | --- |
| Parameter | 미정 |
| 소스 수식 | &#124;a, b&#124; a + b |
| Reduction identity | 0.0 |
| ALU 선택 | ["ReduceAccTree"] |
| 의미 소스 | furiosa-opt-std/src/engine/vector/op/semantics.rs:292 |

직접 encoder 매핑: 미정.

| 예제 필드 | 값 |
| --- | --- |
| inputs | [2.0,3.0] |
| expected | 5.0 |
| representation | numeric |

### 3.39. IntraSliceReduceOpF32::Max

| 항목 | 정의 |
| --- | --- |
| Parameter | 미정 |
| 소스 수식 | &#124;a, b&#124; a.max(b) |
| Reduction identity | f32::NEG_INFINITY |
| ALU 선택 | ["ReduceAccTree"] |
| 의미 소스 | furiosa-opt-std/src/engine/vector/op/semantics.rs:294 |

직접 encoder 매핑: 미정.

| 예제 필드 | 값 |
| --- | --- |
| inputs | [2.0,3.0] |
| expected | 3.0 |
| representation | numeric |

### 3.40. IntraSliceReduceOpF32::Min

| 항목 | 정의 |
| --- | --- |
| Parameter | 미정 |
| 소스 수식 | &#124;a, b&#124; a.min(b) |
| Reduction identity | f32::INFINITY |
| ALU 선택 | ["ReduceAccTree"] |
| 의미 소스 | furiosa-opt-std/src/engine/vector/op/semantics.rs:296 |

직접 encoder 매핑: 미정.

| 예제 필드 | 값 |
| --- | --- |
| inputs | [2.0,3.0] |
| expected | 2.0 |
| representation | numeric |

### 3.41. InterSliceReduceOpI32::Add

| 항목 | 정의 |
| --- | --- |
| Parameter | 미정 |
| 소스 수식 | &#124;a, b&#124; a.wrapping_add(b) |
| Reduction identity | 0 |
| ALU 선택 | 미정 |
| 의미 소스 | furiosa-opt-std/src/engine/vector/op/semantics.rs:315 |

직접 encoder 매핑: 미정.

| 예제 필드 | 값 |
| --- | --- |
| inputs | [2,3] |
| expected | 5 |
| representation | numeric |

### 3.42. InterSliceReduceOpI32::AddSat

| 항목 | 정의 |
| --- | --- |
| Parameter | 미정 |
| 소스 수식 | &#124;a, b&#124; a.saturating_add(b) |
| Reduction identity | 0 |
| ALU 선택 | 미정 |
| 의미 소스 | furiosa-opt-std/src/engine/vector/op/semantics.rs:317 |

직접 encoder 매핑: 미정.

| 예제 필드 | 값 |
| --- | --- |
| inputs | [2,3] |
| expected | 5 |
| representation | numeric |

### 3.43. InterSliceReduceOpI32::Max

| 항목 | 정의 |
| --- | --- |
| Parameter | 미정 |
| 소스 수식 | &#124;a, b&#124; a.max(b) |
| Reduction identity | i32::MIN |
| ALU 선택 | 미정 |
| 의미 소스 | furiosa-opt-std/src/engine/vector/op/semantics.rs:319 |

직접 encoder 매핑: 미정.

| 예제 필드 | 값 |
| --- | --- |
| inputs | [2,3] |
| expected | 3 |
| representation | numeric |

### 3.44. InterSliceReduceOpI32::Min

| 항목 | 정의 |
| --- | --- |
| Parameter | 미정 |
| 소스 수식 | &#124;a, b&#124; a.min(b) |
| Reduction identity | i32::MAX |
| ALU 선택 | 미정 |
| 의미 소스 | furiosa-opt-std/src/engine/vector/op/semantics.rs:321 |

직접 encoder 매핑: 미정.

| 예제 필드 | 값 |
| --- | --- |
| inputs | [2,3] |
| expected | 2 |
| representation | numeric |

### 3.45. InterSliceReduceOpF32::Add

| 항목 | 정의 |
| --- | --- |
| Parameter | 미정 |
| 소스 수식 | &#124;a, b&#124; a + b |
| Reduction identity | 0.0 |
| ALU 선택 | 미정 |
| 의미 소스 | furiosa-opt-std/src/engine/vector/op/semantics.rs:329 |

직접 encoder 매핑: 미정.

| 예제 필드 | 값 |
| --- | --- |
| inputs | [2.0,3.0] |
| expected | 5.0 |
| representation | numeric |

### 3.46. InterSliceReduceOpF32::Max

| 항목 | 정의 |
| --- | --- |
| Parameter | 미정 |
| 소스 수식 | &#124;a, b&#124; a.max(b) |
| Reduction identity | f32::NEG_INFINITY |
| ALU 선택 | 미정 |
| 의미 소스 | furiosa-opt-std/src/engine/vector/op/semantics.rs:331 |

직접 encoder 매핑: 미정.

| 예제 필드 | 값 |
| --- | --- |
| inputs | [2.0,3.0] |
| expected | 3.0 |
| representation | numeric |

### 3.47. InterSliceReduceOpF32::Min

| 항목 | 정의 |
| --- | --- |
| Parameter | 미정 |
| 소스 수식 | &#124;a, b&#124; a.min(b) |
| Reduction identity | f32::INFINITY |
| ALU 선택 | 미정 |
| 의미 소스 | furiosa-opt-std/src/engine/vector/op/semantics.rs:333 |

직접 encoder 매핑: 미정.

| 예제 필드 | 값 |
| --- | --- |
| inputs | [2.0,3.0] |
| expected | 2.0 |
| representation | numeric |

### 3.48. InterSliceReduceOpF32::Mul

| 항목 | 정의 |
| --- | --- |
| Parameter | 미정 |
| 소스 수식 | &#124;a, b&#124; a * b |
| Reduction identity | 1.0 |
| ALU 선택 | 미정 |
| 의미 소스 | furiosa-opt-std/src/engine/vector/op/semantics.rs:335 |

직접 encoder 매핑: 미정.

| 예제 필드 | 값 |
| --- | --- |
| inputs | [2.0,3.0] |
| expected | 6.0 |
| representation | numeric |

### 3.49. FpDivBinaryOp::DivF

| 항목 | 정의 |
| --- | --- |
| Parameter | 미정 |
| 소스 수식 | &#124;a, b&#124; a / b |
| Reduction identity | 미정 |
| ALU 선택 | ["ReduceFpDiv"] |
| 의미 소스 | furiosa-opt-std/src/engine/vector/op/semantics.rs:347 |

직접 encoder 매핑: 미정.

| 예제 필드 | 값 |
| --- | --- |
| inputs | [6.0,2.0] |
| expected | 3.0 |
| representation | numeric |

### 3.50. ClipBinaryOpI32::Min

| 항목 | 정의 |
| --- | --- |
| Parameter | 미정 |
| 소스 수식 | &#124;a, b&#124; a.min(b) |
| Reduction identity | 미정 |
| ALU 선택 | ["ClipMin"] |
| 의미 소스 | furiosa-opt-std/src/engine/vector/op/semantics.rs:374 |

| Encoder field | 값 |
| --- | --- |
| call | word::task_8(source, destination, word::Operation::Minimum(rhs)) |
| arithmetic_cluster_offset | 456 |
| arithmetic_unit_offset | 512 |
| route_word | 13312 |
| mode | 1 |
| immediate_offset | 8 |
| input_lanes | 8 |
| source | src/arch/furiosa/rngd/word.rs |

| 예제 필드 | 값 |
| --- | --- |
| inputs | [-3,2] |
| expected | -3 |
| representation | numeric |

| 연산 입력 조건 | 입력 | 출력 | 자료 |
| --- | --- | --- | --- |
| Minimum(2) | [-2147483648,-1073741825,-7,-1,0,1,1073741824,2147483647] | [-2147483648,-1073741825,-7,-1,0,1,2,2] | rngd-word-native.json |
| Minimum(-3) | [-2147483648,-1073741825,-7,-1,0,1,1073741824,2147483647] | [-2147483648,-1073741825,-7,-3,-3,-3,-3,-3] | rngd-word-native.json |
| Minimum(-2147483648) | [-2147483648,-1073741825,-7,-1,0,1,1073741824,2147483647] | [-2147483648,-2147483648,-2147483648,-2147483648,-2147483648,-2147483648,-2147483648,-2147483648] | rngd-word-native.json |
| Minimum(2147483647) | [-2147483648,-1073741825,-7,-1,0,1,1073741824,2147483647] | [-2147483648,-1073741825,-7,-1,0,1,1073741824,2147483647] | rngd-word-native.json |

### 3.51. ClipBinaryOpI32::Max

| 항목 | 정의 |
| --- | --- |
| Parameter | 미정 |
| 소스 수식 | &#124;a, b&#124; a.max(b) |
| Reduction identity | 미정 |
| ALU 선택 | ["ClipMax"] |
| 의미 소스 | furiosa-opt-std/src/engine/vector/op/semantics.rs:376 |

| Encoder field | 값 |
| --- | --- |
| call | word::task_8(source, destination, word::Operation::Maximum(rhs)) |
| arithmetic_cluster_offset | 456 |
| arithmetic_unit_offset | 488 |
| route_word | 8256 |
| mode | 1 |
| immediate_offset | 8 |
| input_lanes | 8 |
| source | src/arch/furiosa/rngd/word.rs |

| 예제 필드 | 값 |
| --- | --- |
| inputs | [-3,2] |
| expected | 2 |
| representation | numeric |

| 연산 입력 조건 | 입력 | 출력 | 자료 |
| --- | --- | --- | --- |
| Maximum(2) | [-2147483648,-1073741825,-7,-1,0,1,1073741824,2147483647] | [2,2,2,2,2,2,1073741824,2147483647] | rngd-word-native.json |
| Maximum(-3) | [-2147483648,-1073741825,-7,-1,0,1,1073741824,2147483647] | [-3,-3,-3,-1,0,1,1073741824,2147483647] | rngd-word-native.json |
| Maximum(-2147483648) | [-2147483648,-1073741825,-7,-1,0,1,1073741824,2147483647] | [-2147483648,-1073741825,-7,-1,0,1,1073741824,2147483647] | rngd-word-native.json |
| Maximum(2147483647) | [-2147483648,-1073741825,-7,-1,0,1,1073741824,2147483647] | [2147483647,2147483647,2147483647,2147483647,2147483647,2147483647,2147483647,2147483647] | rngd-word-native.json |

### 3.52. ClipBinaryOpI32::AbsMin

| 항목 | 정의 |
| --- | --- |
| Parameter | 미정 |
| 소스 수식 | &#124;a, b&#124; if a.abs() < b.abs() { a } else { b } |
| Reduction identity | 미정 |
| ALU 선택 | ["ClipMin"] |
| 의미 소스 | furiosa-opt-std/src/engine/vector/op/semantics.rs:378 |

직접 encoder 매핑: 미정.

| 예제 필드 | 값 |
| --- | --- |
| inputs | [-3,2] |
| expected | 2 |
| representation | numeric |

#### 수치 계약 불일치

| 항목 | 값 |
| --- | --- |
| inputs | [-7,2] |
| public_semantic_result | 2 |
| candidate_mode | 2 |
| recorded_native_result | -2 |
| receipt | rngd-vector-units-native.json |
| receipt_sha256 | 59d792a2eebcc416a6b2b1b654b30ed034921cb7236cbdae87f3e3eaa883cff5 |
| conclusion | This candidate mode is not equivalent to the public semantic function |
| resolution | Mapping requires further architecture evidence; keep direct encoder unassigned |

### 3.53. ClipBinaryOpI32::AbsMax

| 항목 | 정의 |
| --- | --- |
| Parameter | 미정 |
| 소스 수식 | &#124;a, b&#124; if a.abs() > b.abs() { a } else { b } |
| Reduction identity | 미정 |
| ALU 선택 | ["ClipMax"] |
| 의미 소스 | furiosa-opt-std/src/engine/vector/op/semantics.rs:380 |

직접 encoder 매핑: 미정.

| 예제 필드 | 값 |
| --- | --- |
| inputs | [-3,2] |
| expected | -3 |
| representation | numeric |

#### 수치 계약 불일치

| 항목 | 값 |
| --- | --- |
| inputs | [-1,2] |
| public_semantic_result | 2 |
| candidate_mode | 2 |
| recorded_native_result | -2 |
| receipt | rngd-vector-units-native.json |
| receipt_sha256 | 59d792a2eebcc416a6b2b1b654b30ed034921cb7236cbdae87f3e3eaa883cff5 |
| conclusion | This candidate mode is not equivalent to the public semantic function |
| resolution | Mapping requires further architecture evidence; keep direct encoder unassigned |

### 3.54. ClipBinaryOpI32::AddFxp

| 항목 | 정의 |
| --- | --- |
| Parameter | 미정 |
| 소스 수식 | &#124;a, b&#124; a.wrapping_add(b) |
| Reduction identity | 미정 |
| ALU 선택 | ["ClipAdd"] |
| 의미 소스 | furiosa-opt-std/src/engine/vector/op/semantics.rs:382 |

| Encoder field | 값 |
| --- | --- |
| call | word::task_8(source, destination, word::Operation::ClipAdd(rhs)) |
| arithmetic_cluster_offset | 456 |
| arithmetic_unit_offset | 464 |
| route_word | 4100 |
| mode | 1 |
| immediate_offset | 8 |
| input_lanes | 8 |
| source | src/arch/furiosa/rngd/word.rs |

| 예제 필드 | 값 |
| --- | --- |
| inputs | [-3,2] |
| expected | -1 |
| representation | numeric |

### 3.55. ClipBinaryOpI32::AddFxpSat

| 항목 | 정의 |
| --- | --- |
| Parameter | 미정 |
| 소스 수식 | &#124;a, b&#124; a.saturating_add(b) |
| Reduction identity | 미정 |
| ALU 선택 | ["ClipAdd"] |
| 의미 소스 | furiosa-opt-std/src/engine/vector/op/semantics.rs:384 |

| Encoder field | 값 |
| --- | --- |
| call | word::task_8(source, destination, word::Operation::ClipSaturatingAdd(rhs)) |
| arithmetic_cluster_offset | 456 |
| arithmetic_unit_offset | 464 |
| route_word | 4100 |
| mode | 2 |
| immediate_offset | 8 |
| input_lanes | 8 |
| source | src/arch/furiosa/rngd/word.rs |

| 예제 필드 | 값 |
| --- | --- |
| inputs | [-3,2] |
| expected | -1 |
| representation | numeric |

### 3.56. ClipBinaryOpF32::Min

| 항목 | 정의 |
| --- | --- |
| Parameter | 미정 |
| 소스 수식 | &#124;a, b&#124; a.min(b) |
| Reduction identity | 미정 |
| ALU 선택 | ["ClipMin"] |
| 의미 소스 | furiosa-opt-std/src/engine/vector/op/semantics.rs:416 |

| Encoder field | 값 |
| --- | --- |
| call | float::task_4(source, destination, float::Operation::Minimum(rhs)) |
| arithmetic_cluster_offset | 456 |
| arithmetic_unit_offset | 512 |
| mode | 3 |
| route_word | 13312 |
| immediate_offset | 8 |
| input_lanes | 4 |
| source | src/arch/furiosa/rngd/float.rs |

| 예제 필드 | 값 |
| --- | --- |
| inputs | [-3.0,2.0] |
| expected | -3.0 |
| representation | numeric |

### 3.57. ClipBinaryOpF32::Max

| 항목 | 정의 |
| --- | --- |
| Parameter | 미정 |
| 소스 수식 | &#124;a, b&#124; a.max(b) |
| Reduction identity | 미정 |
| ALU 선택 | ["ClipMax"] |
| 의미 소스 | furiosa-opt-std/src/engine/vector/op/semantics.rs:418 |

| Encoder field | 값 |
| --- | --- |
| call | float::task_4(source, destination, float::Operation::Maximum(rhs)) |
| arithmetic_cluster_offset | 456 |
| arithmetic_unit_offset | 488 |
| mode | 3 |
| route_word | 8256 |
| immediate_offset | 8 |
| input_lanes | 4 |
| source | src/arch/furiosa/rngd/float.rs |

| 예제 필드 | 값 |
| --- | --- |
| inputs | [-3.0,2.0] |
| expected | 2.0 |
| representation | numeric |

### 3.58. ClipBinaryOpF32::AbsMin

| 항목 | 정의 |
| --- | --- |
| Parameter | 미정 |
| 소스 수식 | &#124;a, b&#124; if a.abs() < b.abs() { a } else { b } |
| Reduction identity | 미정 |
| ALU 선택 | ["ClipMin"] |
| 의미 소스 | furiosa-opt-std/src/engine/vector/op/semantics.rs:420 |

직접 encoder 매핑: 미정.

| 예제 필드 | 값 |
| --- | --- |
| inputs | [-3.0,2.0] |
| expected | 2.0 |
| representation | numeric |

#### 수치 계약 불일치

| 항목 | 값 |
| --- | --- |
| inputs | [-7.0,2] |
| public_semantic_result | 2 |
| candidate_mode | 4 |
| recorded_native_result | -2.0 |
| receipt | rngd-vector-units-native.json |
| receipt_sha256 | 59d792a2eebcc416a6b2b1b654b30ed034921cb7236cbdae87f3e3eaa883cff5 |
| conclusion | This candidate mode is not equivalent to the public semantic function |
| resolution | Mapping requires further architecture evidence; keep direct encoder unassigned |

### 3.59. ClipBinaryOpF32::AbsMax

| 항목 | 정의 |
| --- | --- |
| Parameter | 미정 |
| 소스 수식 | &#124;a, b&#124; if a.abs() > b.abs() { a } else { b } |
| Reduction identity | 미정 |
| ALU 선택 | ["ClipMax"] |
| 의미 소스 | furiosa-opt-std/src/engine/vector/op/semantics.rs:422 |

직접 encoder 매핑: 미정.

| 예제 필드 | 값 |
| --- | --- |
| inputs | [-3.0,2.0] |
| expected | -3.0 |
| representation | numeric |

#### 수치 계약 불일치

| 항목 | 값 |
| --- | --- |
| inputs | [-1.0,2] |
| public_semantic_result | 2 |
| candidate_mode | 4 |
| recorded_native_result | -2.0 |
| receipt | rngd-vector-units-native.json |
| receipt_sha256 | 59d792a2eebcc416a6b2b1b654b30ed034921cb7236cbdae87f3e3eaa883cff5 |
| conclusion | This candidate mode is not equivalent to the public semantic function |
| resolution | Mapping requires further architecture evidence; keep direct encoder unassigned |

### 3.60. ClipBinaryOpF32::Add

| 항목 | 정의 |
| --- | --- |
| Parameter | 미정 |
| 소스 수식 | &#124;a, b&#124; a + b |
| Reduction identity | 미정 |
| ALU 선택 | ["ClipAdd"] |
| 의미 소스 | furiosa-opt-std/src/engine/vector/op/semantics.rs:424 |

| Encoder field | 값 |
| --- | --- |
| call | float::task_4(source, destination, float::Operation::ClipAdd(rhs)) |
| arithmetic_cluster_offset | 456 |
| arithmetic_unit_offset | 464 |
| mode | 3 |
| route_word | 4100 |
| immediate_offset | 8 |
| input_lanes | 4 |
| source | src/arch/furiosa/rngd/float.rs |

| 예제 필드 | 값 |
| --- | --- |
| inputs | [-3.0,2.0] |
| expected | -1.0 |
| representation | numeric |

<a id="section-4"></a>

## 4. Lowering Constants

| 이름 | 타입 | 표현 | 소스 |
| --- | --- | --- | --- |
| BITS_PER_BYTE | usize | 8 | furiosa-opt-lower/src/verify/mod.rs:94 |
| FLIT_BYTES | usize | 32 | furiosa-opt-lower/src/verify/mod.rs:97 |
| VRF_BYTES | usize | 8 * 1024 | furiosa-opt-lower/src/verify/mod.rs:99 |
| VRF_CACHE_BYTES | usize | 1024 | furiosa-opt-lower/src/verify/mod.rs:101 |
| SRAM_ACCESS_BYTES | usize | 8 | furiosa-opt-lower/src/verify/mod.rs:105 |
| DM_WRITE_ALIGN_BYTES | usize | 8 | furiosa-opt-lower/src/verify/mod.rs:107 |
| TEMPORAL_ACCUMULATOR_COLS | usize | 32 | furiosa-opt-lower/src/verify/mod.rs:109 |
| COMMIT_BASE_SIZE | usize | 8 | furiosa-opt-lower-types/src/commit.rs:15 |
| FETCH_BASE_BYTES | usize | 8 | furiosa-opt-lower-types/src/fetch.rs:9 |
| MAX_SEQUENCER_ENTRIES | usize | 8 | furiosa-opt-lower-types/src/sequencer.rs:18 |

<a id="section-5"></a>

## 5. Lowering Function Contracts

lexical predicate는 완전한 경로 조건이 아니다. private FFI wrapper는 구현 의미를 별도 복원해야 한다.

### 5.1. config_transpose

```rust
pub fn config_transpose(input: TransposeInput) -> Result<TransposeConfig, TransposeError>
```

| 항목 | 정의 |
| --- | --- |
| 소스 | furiosa-opt-lower/src/lowering/mod.rs:111 |
| 구현 경계 | private FFI wrapper |
| private FFI | ["config_transpose"] |
| predicate | [] |
| error symbols | [] |

### 5.2. config_fetch

```rust
pub fn config_fetch(input: FetchInput) -> Result<StreamSequencerConfig, FetchError>
```

| 항목 | 정의 |
| --- | --- |
| 소스 | furiosa-opt-lower/src/lowering/mod.rs:125 |
| 구현 경계 | private FFI wrapper |
| private FFI | ["config_fetch"] |
| predicate | [] |
| error symbols | [] |

### 5.3. config_fetch_lift_bases

```rust
pub fn config_fetch_lift_bases(input: FetchLiftBasesInput) -> Result<Vec<usize>, FetchBaseError>
```

| 항목 | 정의 |
| --- | --- |
| 소스 | furiosa-opt-lower/src/lowering/mod.rs:139 |
| 구현 경계 | private FFI wrapper |
| private FFI | ["config_fetch_lift_bases"] |
| predicate | [] |
| error symbols | [] |

### 5.4. config_fetch_base_aligned

```rust
pub fn config_fetch_base_aligned(input: FetchBaseAlignedInput) -> Result<(), FetchBaseError>
```

| 항목 | 정의 |
| --- | --- |
| 소스 | furiosa-opt-lower/src/lowering/mod.rs:146 |
| 구현 경계 | private FFI wrapper |
| private FFI | ["config_fetch_base_aligned"] |
| predicate | [] |
| error symbols | [] |

### 5.5. config_commit

```rust
pub fn config_commit(input: CommitInput) -> Result<StreamSequencerConfig, CommitError>
```

| 항목 | 정의 |
| --- | --- |
| 소스 | furiosa-opt-lower/src/lowering/mod.rs:151 |
| 구현 경계 | private FFI wrapper |
| private FFI | ["config_commit"] |
| predicate | [] |
| error symbols | [] |

### 5.6. config_divide_exact

```rust
pub fn config_divide_exact(input: DivideInput) -> Result<Vec<DivideTerm>, DivideError>
```

| 항목 | 정의 |
| --- | --- |
| 소스 | furiosa-opt-lower/src/lowering/mod.rs:156 |
| 구현 경계 | private FFI wrapper |
| private FFI | ["config_divide_exact"] |
| predicate | [] |
| error symbols | [] |

### 5.7. config_divide_relaxed

```rust
pub fn config_divide_relaxed(input: DivideInput) -> RelaxedDivision
```

| 항목 | 정의 |
| --- | --- |
| 소스 | furiosa-opt-lower/src/lowering/mod.rs:163 |
| 구현 경계 | private FFI wrapper |
| private FFI | ["config_divide_relaxed"] |
| predicate | [] |
| error symbols | [] |

### 5.8. config_switch

```rust
pub fn config_switch(input: SwitchInput) -> Result<SwitchConfig, SwitchError>
```

| 항목 | 정의 |
| --- | --- |
| 소스 | furiosa-opt-lower/src/lowering/mod.rs:168 |
| 구현 경계 | private FFI wrapper |
| private FFI | ["config_switch"] |
| predicate | [] |
| error symbols | [] |

### 5.9. config_tile

```rust
pub fn config_tile(input: TileInput) -> Result<(), TileError>
```

| 항목 | 정의 |
| --- | --- |
| 소스 | furiosa-opt-lower/src/lowering/mod.rs:197 |
| 구현 경계 | public Rust body; transitive dependencies retain their own scope |
| private FFI | [] |
| predicate | ["split == requested"] |
| error symbols | ["TileError::UnexpectedView"] |

### 5.10. config_pad

```rust
pub fn config_pad(input: PadInput) -> Result<(), PadError>
```

| 항목 | 정의 |
| --- | --- |
| 소스 | furiosa-opt-lower/src/lowering/mod.rs:244 |
| 구현 경계 | private FFI wrapper |
| private FFI | ["config_pad"] |
| predicate | [] |
| error symbols | [] |

### 5.11. config_cast

```rust
pub fn config_cast(input: CastInput) -> Result<(), CastError>
```

| 항목 | 정의 |
| --- | --- |
| 소스 | furiosa-opt-lower/src/verify/engine/cast.rs:58 |
| 구현 경계 | public Rust body; transitive dependencies retain their own scope |
| private FFI | [] |
| predicate | ["expected_packet != out_packet"] |
| error symbols | ["CastError::PacketMismatch"] |

### 5.12. config_collect

```rust
pub fn config_collect(input: CollectInput) -> Result<(), CollectError>
```

| 항목 | 정의 |
| --- | --- |
| 소스 | furiosa-opt-lower/src/verify/engine/collect.rs:141 |
| 구현 경계 | public Rust body; transitive dependencies retain their own scope |
| private FFI | [] |
| predicate | ["expected_packet != out_packet","expected_time != out_time"] |
| error symbols | ["CollectError::PacketMismatch","CollectError::TimeMismatch"] |

### 5.13. config_to_trf

```rust
pub fn config_to_trf(input: ToTrfInput) -> Result<(), ToTrfError>
```

| 항목 | 정의 |
| --- | --- |
| 소스 | furiosa-opt-lower/src/verify/engine/collect.rs:183 |
| 구현 경계 | public Rust body; transitive dependencies retain their own scope |
| private FFI | [] |
| predicate | ["!is_valid_lane_size(lane_size)","total_trf_bytes > capacity","!time_size.is_multiple_of(lane_size)","time_outer != lane_n","expected_element != element_n"] |
| error symbols | ["ElementSizeError::ElementCountOverflow","ToTrfError::ElementMismatch","ToTrfError::ExceedsCapacity","ToTrfError::LaneDoesNotDivideTime","ToTrfError::LaneMismatch","ToTrfError::LaneSize"] |

### 5.14. config_to_vrf

```rust
pub fn config_to_vrf(input: ToVrfInput) -> Result<(), ToVrfError>
```

| 항목 | 정의 |
| --- | --- |
| 소스 | furiosa-opt-lower/src/verify/engine/collect.rs:251 |
| 구현 경계 | public Rust body; transitive dependencies retain their own scope |
| private FFI | [] |
| predicate | ["bytes > VRF_BYTES","expected != got"] |
| error symbols | ["ToVrfError::ElementMismatch","ToVrfError::ExceedsCapacity"] |

### 5.15. config_commit_trim

```rust
pub fn config_commit_trim(input: CommitTrimInput) -> Result<(), CommitTrimError>
```

| 항목 | 정의 |
| --- | --- |
| 소스 | furiosa-opt-lower/src/verify/engine/commit_adapter.rs:74 |
| 구현 경계 | public Rust body; transitive dependencies retain their own scope |
| private FFI | [] |
| predicate | ["!COMMIT_VALID_PACKET_SIZES.contains(&out_packet_bytes)","!input.out_packet.is_resize_of(&input.in_packet)"] |
| error symbols | ["CommitTrimError::InvalidWidth","CommitTrimError::PacketMismatch"] |

### 5.16. config_commit_cast

```rust
pub fn config_commit_cast(input: CommitCastInput) -> Result<(), CommitCastError>
```

| 항목 | 정의 |
| --- | --- |
| 소스 | furiosa-opt-lower/src/verify/engine/commit_adapter.rs:89 |
| 구현 경계 | public Rust body; transitive dependencies retain their own scope |
| private FFI | [] |
| predicate | ["legal.contains(&commit_in_size)"] |
| error symbols | ["CommitCastError::InvalidWidth"] |

### 5.17. config_contract_lane

```rust
pub fn config_contract_lane(input: ContractLaneInput) -> Result<(), ContractLaneError>
```

| 항목 | 정의 |
| --- | --- |
| 소스 | furiosa-opt-lower/src/verify/engine/contraction/lane.rs:129 |
| 구현 경계 | public Rust body; transitive dependencies retain their own scope |
| private FFI | [] |
| predicate | ["in_packet.size() > TEMPORAL_ACCUMULATOR_COLS","out_packet.size() != CONTRACT_LANE_OUT_PACKET_ELEMENTS","!is_valid_lane_size(lane_size)","out_packet.normalize() != expected_out_packet","packet_inner.normalize() != out_packet.normalize()","outer_time.normalize() != in_time.normalize()","padded_lane * inner_time * padded_packet > ACCUMULATOR_CAPACITY_ELEMENTS"] |
| error symbols | ["ContractLaneError::BufferExceeded","ContractLaneError::InconsistentReduceTime","ContractLaneError::LaneSize","ContractLaneError::OutPacketMismatch","ContractLaneError::OutPacketSize","ContractLaneError::OuterTimeMismatch","ContractLaneError::PacketTooWide"] |

### 5.18. config_stream_adapter

```rust
pub fn config_stream_adapter(input: StreamAdapterInput) -> Result<(), StreamAdapterError>
```

| 항목 | 정의 |
| --- | --- |
| 소스 | furiosa-opt-lower/src/verify/engine/contraction/outer/stream_adapter.rs:48 |
| 구현 경계 | public Rust body; transitive dependencies retain their own scope |
| private FFI | [] |
| predicate | ["!is_valid_lane_size(in_lane.size())","!out_packet_bytes.is_multiple_of(FLIT_BYTES) &#124;&#124; ![1, 2].contains(&(out_packet_bytes / FLIT_BYTES))","!in_time.size().is_multiple_of(pack_size)","out_packet_flit.normalize() != in_packet.normalize()","out_packet_packed.normalize() != time_packed.normalize()","!out_time.size().is_multiple_of(time_outer.size())","out_time_outer.normalize() != time_outer.normalize()"] |
| error symbols | ["StreamAdapterError::FlitMismatch","StreamAdapterError::LaneSize","StreamAdapterError::OutPacketFlits","StreamAdapterError::OutTimeMismatch","StreamAdapterError::PackedCellsMismatch","StreamAdapterError::TimeIndivisible","StreamAdapterError::TimeNotPackable"] |

### 5.19. config_contract_packet

```rust
pub fn config_contract_packet(input: ContractPacketInput) -> Result<(), ContractPacketError>
```

| 항목 | 정의 |
| --- | --- |
| 소스 | furiosa-opt-lower/src/verify/engine/contraction/packet.rs:36 |
| 구현 경계 | public Rust body; transitive dependencies retain their own scope |
| private FFI | [] |
| predicate | ["![32, 64].contains(&packet_size)","out_packet_elems > TEMPORAL_ACCUMULATOR_COLS","!out_packet_elems.is_power_of_two()","!is_valid_contraction"] |
| error symbols | ["ContractPacketError::InvalidPacketSize","ContractPacketError::NotAContraction","ContractPacketError::OutPacketNotPow2","ContractPacketError::OutPacketTooWide"] |

### 5.20. config_contract_time

```rust
pub fn config_contract_time(input: ContractTimeInput) -> Result<(), ContractTimeError>
```

| 항목 | 정의 |
| --- | --- |
| 소스 | furiosa-opt-lower/src/verify/engine/contraction/time.rs:43 |
| 구현 경계 | public Rust body; transitive dependencies retain their own scope |
| private FFI | [] |
| predicate | ["!division_terms .windows(2) .all(&#124;w&#124; w[0].divisor_stride > w[1].divisor_stride)","let Some((first, _)) = boundaries.first() && first.divisor_stride != 1","term.divisor_stride * extent != end"] |
| error symbols | ["ContractTimeError::Indivisible","ContractTimeError::LeadingPadding","ContractTimeError::OrderNotPreserved","ContractTimeError::PaddingNotPreserved"] |

### 5.21. config_fetch_dimensions

```rust
pub fn config_fetch_dimensions(input: FetchDimensionsInput) -> Result<(), FetchError>
```

| 항목 | 정의 |
| --- | --- |
| 소스 | furiosa-opt-lower/src/verify/engine/fetch.rs:85 |
| 구현 경계 | public Rust body; transitive dependencies retain their own scope |
| private FFI | [] |
| predicate | ["!FETCH_VALID_CLUSTER_SIZES.contains(&cluster_size)","!FETCH_VALID_SLICE_SIZES.contains(&slice_size)"] |
| error symbols | ["FetchError::ClusterSize","FetchError::SliceSize"] |

### 5.22. config_fetch_lift

```rust
pub fn config_fetch_lift(input: FetchLiftInput) -> Result<Mapping, FetchLiftError>
```

| 항목 | 정의 |
| --- | --- |
| 소스 | furiosa-opt-lower/src/verify/engine/fetch.rs:100 |
| 구현 경계 | public Rust body; transitive dependencies retain their own scope |
| private FFI | [] |
| predicate | ["in_placement.size() != out_placement.size()","in_placement == out_placement","!in_placement.size().is_power_of_two()","input == output","!matches!(&input, Mapping::Broadcast","output.idents().is_empty()","lifted.idents().is_empty()"] |
| error symbols | ["FetchLiftError::NoAxisLifted","FetchLiftError::PaddingLift","FetchLiftError::PlacementMismatch","FetchLiftError::PlacementSizeMismatch","FetchLiftError::UnsupportedPlacementSize"] |

### 5.23. config_fetch_volume

```rust
pub fn config_fetch_volume( context: FetchContext, input_element_bits: usize, output_element_bits: usize, volume_to_fetch: usize, ) -> Result<usize, FetchVolumeError>
```

| 항목 | 정의 |
| --- | --- |
| 소스 | furiosa-opt-lower/src/verify/engine/fetch_adapter.rs:58 |
| 구현 경계 | public Rust body; transitive dependencies retain their own scope |
| private FFI | [] |
| predicate | [] |
| error symbols | [] |

### 5.24. config_vrf_operand

```rust
pub fn config_vrf_operand(input: VrfOperandInput) -> Result<(), VrfOperandError>
```

| 항목 | 정의 |
| --- | --- |
| 소스 | furiosa-opt-lower/src/verify/engine/vector/operand.rs:75 |
| 구현 경계 | public Rust body; transitive dependencies retain their own scope |
| private FFI | [] |
| predicate | ["has_write_hole(&vrf_element)","!packet_reads_one_access(&vrf_element, &stream_packet)"] |
| error symbols | ["SequencerError::InputBottomPadding","SequencerError::StreamUnmatchedSegment","SequencerError::Unconsumed","UnreadableCause::Unmatched","UnreadableCause::Unread","UnreadableCause::WriteHole","VrfOperandError::PacketNotIndexable","VrfOperandError::Unreadable"] |

### 5.25. config_vector_narrow_split

```rust
pub fn config_vector_narrow_split(input: VectorNarrowSplitInput) -> Result<(), VectorError>
```

| 항목 | 정의 |
| --- | --- |
| 소스 | furiosa-opt-lower/src/verify/engine/vector/tensor.rs:212 |
| 구현 경계 | public Rust body; transitive dependencies retain their own scope |
| private FFI | [] |
| predicate | ["in_packet.size() != ONE_FLIT_ELEMENTS","expected_time != out_time","out_packet.size() != HALF_FLIT_ELEMENTS","expected_packet != out_packet"] |
| error symbols | ["VectorError::SplitOutputSize","VectorError::SplitPacketMismatch","VectorError::SplitRequiresOneFlit","VectorError::SplitTimeMismatch"] |

### 5.26. config_vector_widen_concat

```rust
pub fn config_vector_widen_concat(input: VectorWidenConcatInput) -> Result<(), VectorError>
```

| 항목 | 정의 |
| --- | --- |
| 소스 | furiosa-opt-lower/src/verify/engine/vector/tensor.rs:248 |
| 구현 경계 | public Rust body; transitive dependencies retain their own scope |
| private FFI | [] |
| predicate | ["in_packet.size() != HALF_FLIT_ELEMENTS","out_packet.size() != ONE_FLIT_ELEMENTS","expected_time != out_time","expected_packet != out_packet"] |
| error symbols | ["VectorError::ConcatOutputSize","VectorError::ConcatPacketMismatch","VectorError::ConcatRequiresWay4","VectorError::ConcatTimeMismatch"] |

### 5.27. config_vector_narrow_trim

```rust
pub fn config_vector_narrow_trim(input: VectorNarrowTrimInput) -> Result<(), VectorError>
```

| 항목 | 정의 |
| --- | --- |
| 소스 | furiosa-opt-lower/src/verify/engine/vector/tensor.rs:283 |
| 구현 경계 | public Rust body; transitive dependencies retain their own scope |
| private FFI | [] |
| predicate | ["in_packet.size() != ONE_FLIT_ELEMENTS","packet_outer.normalize() != <m![1 # 2]>::to_value().normalize()","out_packet.size() != HALF_FLIT_ELEMENTS","packet_inner.normalize() != out_packet"] |
| error symbols | ["VectorError::TrimBackNotDummy","VectorError::TrimInputSize","VectorError::TrimOutputSize","VectorError::TrimPacketMismatch"] |

### 5.28. config_vector_widen_pad

```rust
pub fn config_vector_widen_pad(input: VectorWidenPadInput) -> Result<(), VectorError>
```

| 항목 | 정의 |
| --- | --- |
| 소스 | furiosa-opt-lower/src/verify/engine/vector/tensor.rs:307 |
| 구현 경계 | public Rust body; transitive dependencies retain their own scope |
| private FFI | [] |
| predicate | ["in_packet.size() != HALF_FLIT_ELEMENTS","out_packet.size() != ONE_FLIT_ELEMENTS","expected != out_packet"] |
| error symbols | ["VectorError::PadInputSize","VectorError::PadOutputSize","VectorError::PadPacketMismatch"] |

### 5.29. config_vector_intra_slice_unzip

```rust
pub fn config_vector_intra_slice_unzip(input: VectorIntraSliceUnzipInput) -> Result<usize, VectorError>
```

| 항목 | 정의 |
| --- | --- |
| 소스 | furiosa-opt-lower/src/verify/engine/vector/tensor.rs:329 |
| 구현 경계 | public Rust body; transitive dependencies retain their own scope |
| private FFI | [] |
| predicate | ["axis.idents().contains(&group_axis)","group_volume > max_volume"] |
| error symbols | ["VectorError::UnzipGroupAxisMissing","VectorError::UnzipGroupTooLarge"] |

### 5.30. config_reduce_label

```rust
pub fn config_reduce_label(input: ReduceLabelInput) -> Result<(), VectorError>
```

| 항목 | 정의 |
| --- | --- |
| 소스 | furiosa-opt-lower/src/verify/engine/vector/tensor.rs:359 |
| 구현 경계 | public Rust body; transitive dependencies retain their own scope |
| private FFI | [] |
| predicate | ["!quotient.idents().iter().all(&#124;ident&#124; ident == &reduce_label)","!division_terms .iter() .all(&#124;d&#124; d.idents.iter().all(&#124;ident&#124; ident != &reduce_label))","slots > INTRA_SLICE_ACCUMULATOR_SLOTS","packet != out_packet && out_packet != <m![1 # 4]>::to_value().normalize()"] |
| error symbols | ["VectorError::ReduceAccumulatorsExceeded","VectorError::ReduceAxisNotFullyReduced","VectorError::ReduceLabelMismatch","VectorError::ReducePacketMismatch"] |

### 5.31. config_slice

```rust
pub fn config_slice(request: SliceRequest) -> Result<SlicePlan, SliceError>
```

| 항목 | 정의 |
| --- | --- |
| 소스 | furiosa-opt-lower/src/verify/slice/config.rs:69 |
| 구현 경계 | public Rust body; transitive dependencies retain their own scope |
| private FFI | [] |
| predicate | [] |
| error symbols | [] |

### 5.32. config_outermost_dm_slice

```rust
pub fn config_outermost_dm_slice( axis: Mapping, element: Mapping, output: Mapping, element_bits: usize, ) -> Result<usize, SliceError>
```

| 항목 | 정의 |
| --- | --- |
| 소스 | furiosa-opt-lower/src/verify/slice/config.rs:88 |
| 구현 경계 | public Rust body; transitive dependencies retain their own scope |
| private FFI | [] |
| predicate | ["actual_output != output","outer.normalize() != axis.normalize()","has_bottom_padding(&tail)"] |
| error symbols | ["SliceError::AxisNotFound","SliceError::BottomHoleTail","SliceError::NotOutermost","SliceError::UnexpectedOutput"] |

### 5.33. validate_slice_indices

```rust
pub fn validate_slice_indices( indices_by_target: &[usize], num_targets: usize, axis: &Mapping, ) -> Result<(), SlicePatternError>
```

| 항목 | 정의 |
| --- | --- |
| 소스 | furiosa-opt-lower/src/verify/slice/pattern.rs:114 |
| 구현 경계 | public Rust body; transitive dependencies retain their own scope |
| private FFI | [] |
| predicate | ["indices_by_target.len() != num_targets"] |
| error symbols | ["SlicePatternError::WrongIndexCount"] |

### 5.34. validate_chip_shuffle

```rust
pub fn validate_chip_shuffle(source_chips_by_target: &[usize], num_chips: usize) -> Result<(), SlicePatternError>
```

| 항목 | 정의 |
| --- | --- |
| 소스 | furiosa-opt-lower/src/verify/slice/pattern.rs:132 |
| 구현 경계 | public Rust body; transitive dependencies retain their own scope |
| private FFI | [] |
| predicate | ["source_chips_by_target.len() != num_chips","source_chip >= num_chips","seen[source_chip]"] |
| error symbols | ["SlicePatternError::DuplicateSource","SlicePatternError::InvalidSource","SlicePatternError::WrongSourceCount"] |

### 5.35. validate_sram_redistribution

```rust
pub fn validate_sram_redistribution( entries_by_target: &[SramRedistributeEntry], chip_mapping: &Mapping, cluster_mapping: &Mapping, slice_axes: &[Mapping], ) -> Result<(), SlicePatternError>
```

| 항목 | 정의 |
| --- | --- |
| 소스 | furiosa-opt-lower/src/verify/slice/pattern.rs:160 |
| 구현 경계 | public Rust body; transitive dependencies retain their own scope |
| private FFI | [] |
| predicate | ["entries_by_target.len() != num_targets","source.source_chip >= num_chips &#124;&#124; source.source_cluster >= num_clusters","seen[source_index]","target_is_live && !source_is_live","source.slice_indices.len() != slice_axes.len()","let Some((&first, rest)) = source_chips.split_first() && rest.iter().any(&#124;source&#124; *source != first)","let Some((&first, rest)) = source_clusters.split_first() && rest.iter().any(&#124;source&#124; *source != first)"] |
| error symbols | ["SlicePatternError::DuplicatePlacement","SlicePatternError::InvalidPlacement","SlicePatternError::NonUniformSourceChip","SlicePatternError::NonUniformSourceCluster","SlicePatternError::PaddedSourcePlacement","SlicePatternError::WrongCoordinateCount","SlicePatternError::WrongPlacementCount"] |

<a id="section-6"></a>

## 6. Reference

[rngd-vector-semantics.json](../../../tests/reference/rngd-vector-semantics.json); [rngd-lowering-contracts.json](../../../tests/reference/rngd-lowering-contracts.json).
