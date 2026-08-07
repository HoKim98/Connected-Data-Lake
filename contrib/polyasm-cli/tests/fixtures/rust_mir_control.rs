pub fn polyasm_entry() -> u32 {
    let mut index = 0_u32;
    let mut sum = 0_u32;
    while index < 5 {
        sum = sum + index;
        index = index + 1;
    }
    if sum == 10 { sum + 32 } else { 0 }
}

fn main() {
    polyasm_entry();
}
