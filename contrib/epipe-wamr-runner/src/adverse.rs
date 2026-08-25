#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum GuestCase {
    Forward,
    NoCallback,
    DoubleCallback,
    Mutate(usize),
    TrapAfterCallback,
    MissingExport,
    Malformed,
}

fn emit_uleb_u32(mut value: u32, output: &mut Vec<u8>) {
    loop {
        let mut byte = (value & 0x7f) as u8;
        value >>= 7;
        if value != 0 {
            byte |= 0x80;
        }
        output.push(byte);
        if value == 0 {
            break;
        }
    }
}

fn emit_sleb_i32(mut value: i32, output: &mut Vec<u8>) {
    loop {
        let byte = (value as u8) & 0x7f;
        value >>= 7;
        let done = (value == 0 && byte & 0x40 == 0)
            || (value == -1 && byte & 0x40 != 0);
        output.push(if done { byte } else { byte | 0x80 });
        if done {
            break;
        }
    }
}

fn emit_fixed_uleb5_u32(value: u32, output: &mut Vec<u8>) {
    output.extend_from_slice(&[
        (value as u8 & 0x7f) | 0x80,
        ((value >> 7) as u8 & 0x7f) | 0x80,
        ((value >> 14) as u8 & 0x7f) | 0x80,
        ((value >> 21) as u8 & 0x7f) | 0x80,
        (value >> 28) as u8 & 0x0f,
    ]);
}

fn emit_name(name: &str, output: &mut Vec<u8>) {
    emit_uleb_u32(name.len().try_into().unwrap(), output);
    output.extend_from_slice(name.as_bytes());
}

fn emit_section(id: u8, payload: Vec<u8>, module: &mut Vec<u8>) {
    module.push(id);
    emit_uleb_u32(payload.len().try_into().unwrap(), module);
    module.extend(payload);
}

fn emit_argument(index: usize, mutate: Option<usize>, body: &mut Vec<u8>) {
    body.extend_from_slice(&[0x20, u8::try_from(index).unwrap()]);
    if mutate == Some(index) {
        body.extend_from_slice(&[0x42, 1, 0x85]);
    }
}

fn emit_arguments(mutate: Option<usize>, body: &mut Vec<u8>) {
    for index in 0..8 {
        emit_argument(index, mutate, body);
    }
}

fn emit_call(body: &mut Vec<u8>) {
    body.push(0x10);
    emit_fixed_uleb5_u32(0, body);
}

pub(crate) fn encode_guest(case: GuestCase) -> Result<Vec<u8>, String> {
    if let GuestCase::Mutate(index) = case
        && index >= 8
    {
        return Err(format!(
            "mutation index {index} is outside the scalar cut"
        ));
    }
    let malformed = matches!(case, GuestCase::Malformed);
    let behavior = if malformed { GuestCase::Forward } else { case };
    let mut module = b"\0asm\x01\0\0\0".to_vec();

    let mut types = vec![1, 0x60, 8];
    types.extend([0x7e; 8]);
    types.extend_from_slice(&[1, 0x7e]);
    emit_section(1, types, &mut module);

    let mut imports = vec![1];
    emit_name("epipe_host", &mut imports);
    emit_name("submit", &mut imports);
    imports.extend_from_slice(&[0, 0]);
    emit_section(2, imports, &mut module);
    emit_section(3, vec![1, 0], &mut module);
    emit_section(5, vec![1, 0, 16], &mut module);

    let mut globals = vec![1, 0x7f, 1, 0x41];
    emit_sleb_i32(1_048_576, &mut globals);
    globals.push(0x0b);
    emit_section(6, globals, &mut module);

    let mut exports = vec![if matches!(behavior, GuestCase::MissingExport) {
        1
    } else {
        2
    }];
    emit_name("memory", &mut exports);
    exports.extend_from_slice(&[2, 0]);
    if !matches!(behavior, GuestCase::MissingExport) {
        emit_name("consume", &mut exports);
        exports.extend_from_slice(&[0, 1]);
    }
    emit_section(7, exports, &mut module);

    let mut body = vec![0];
    match behavior {
        GuestCase::Forward | GuestCase::MissingExport => {
            emit_arguments(None, &mut body);
            emit_call(&mut body);
        }
        GuestCase::NoCallback => body.extend_from_slice(&[0x42, 0]),
        GuestCase::DoubleCallback => {
            emit_arguments(None, &mut body);
            emit_call(&mut body);
            body.push(0x1a);
            emit_arguments(None, &mut body);
            emit_call(&mut body);
        }
        GuestCase::Mutate(index) => {
            emit_arguments(Some(index), &mut body);
            emit_call(&mut body);
        }
        GuestCase::TrapAfterCallback => {
            emit_arguments(None, &mut body);
            emit_call(&mut body);
            body.extend_from_slice(&[0x1a, 0x00]);
        }
        GuestCase::Malformed => unreachable!(),
    }
    body.push(0x0b);
    let mut code = vec![1];
    emit_uleb_u32(body.len().try_into().unwrap(), &mut code);
    code.extend(body);
    emit_section(10, code, &mut module);
    if malformed {
        module.pop();
    }
    Ok(module)
}
