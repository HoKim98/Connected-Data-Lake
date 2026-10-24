use crate::consts::native::strings::*;

pub(super) fn pointer_arguments(ordinal: u32) -> Option<&'static [usize]> {
    match ordinal {
        STRCMP | STRCASECMP | STRNCASECMP | STRSPN | STRCSPN | STRSTR
        | STRCASESTR | STRNSTR | STRNCASESTR => Some(&[0, 1]),
        STRCHR | STRCHRNUL | STRNCHR | STRRCHR | STRLEN | STRNLEN => Some(&[0]),
        _ => None,
    }
}

fn lower(value: u8) -> u8 {
    if matches!(value, b'A'..=b'Z' | 0xc0..=0xd6 | 0xd8..=0xde) {
        value + 32
    } else {
        value
    }
}

pub(super) fn execute(
    ordinal: u32,
    args: &[u64],
    read: impl Fn(u64) -> Option<u8>,
) -> Result<i64, i32> {
    let byte = |base: u64, offset: u64| {
        base.checked_add(offset).and_then(&read).ok_or(libc::EFAULT)
    };
    match ordinal {
        STRCMP | STRCASECMP | STRNCASECMP => {
            let length = if ordinal == STRNCASECMP {
                args[2]
            } else {
                LIMIT
            };
            for offset in 0..length.min(LIMIT) {
                let mut left = byte(args[0], offset)?;
                let mut right = byte(args[1], offset)?;
                if ordinal != STRCMP {
                    left = lower(left);
                    right = lower(right);
                }
                if left != right {
                    return Ok(if left.cast_signed() < right.cast_signed() {
                        -1
                    } else {
                        1
                    });
                }
                if left == 0 {
                    return Ok(0);
                }
            }
            if length >= LIMIT {
                Err(libc::E2BIG)
            } else {
                Ok(0)
            }
        }
        STRCHR | STRCHRNUL | STRNCHR | STRRCHR | STRLEN | STRNLEN => {
            let length = if matches!(ordinal, STRNCHR | STRNLEN) {
                args[1]
            } else {
                LIMIT
            };
            let character = if ordinal == STRNCHR { args[2] } else { args[1] };
            let mut last = -i64::from(libc::ENOENT);
            for offset in 0..length.min(LIMIT) {
                let value = byte(args[0], offset)?;
                if matches!(ordinal, STRLEN | STRNLEN) {
                    if value == 0 {
                        return Ok(offset as i64);
                    }
                } else if ordinal == STRRCHR {
                    if i32::from(value.cast_signed()) == character as i32 {
                        last = offset as i64;
                    }
                    if value == 0 {
                        return Ok(last);
                    }
                } else {
                    if value == character as u8
                        || ordinal == STRCHRNUL && value == 0
                    {
                        return Ok(offset as i64);
                    }
                    if value == 0 {
                        return Err(libc::ENOENT);
                    }
                }
            }
            if length >= LIMIT {
                Err(libc::E2BIG)
            } else if ordinal == STRNLEN {
                Ok(length as i64)
            } else {
                Err(libc::ENOENT)
            }
        }
        STRSPN | STRCSPN => {
            let mut membership = [None; 256];
            for offset in 0..LIMIT {
                let value = byte(args[0], offset)?;
                if value == 0 {
                    return Ok(offset as i64);
                }
                let contains =
                    if let Some(contains) = membership[usize::from(value)] {
                        contains
                    } else {
                        let mut found = None;
                        for index in 0..LIMIT {
                            let member = byte(args[1], index)?;
                            if member == value || member == 0 {
                                found = Some(member == value);
                                break;
                            }
                        }
                        let found = found.ok_or(libc::E2BIG)?;
                        membership[usize::from(value)] = Some(found);
                        found
                    };
                if contains == (ordinal == STRCSPN) {
                    return Ok(offset as i64);
                }
            }
            Err(libc::E2BIG)
        }
        STRSTR | STRCASESTR | STRNSTR | STRNCASESTR => {
            let length = if matches!(ordinal, STRNSTR | STRNCASESTR) {
                args[2]
            } else {
                LIMIT
            };
            let ignore_case = matches!(ordinal, STRCASESTR | STRNCASESTR);
            for offset in 0..LIMIT {
                let mut index = 0;
                while offset + index <= length && index < LIMIT {
                    let mut right = byte(args[1], index)?;
                    if right == 0 {
                        return Ok(offset as i64);
                    }
                    if offset + index == length {
                        break;
                    }
                    let mut left = byte(args[0], offset + index)?;
                    if ignore_case {
                        left = lower(left);
                        right = lower(right);
                    }
                    if left == 0 {
                        return Err(libc::ENOENT);
                    }
                    if left != right {
                        break;
                    }
                    index += 1;
                }
                if index == LIMIT {
                    return Err(libc::E2BIG);
                }
                if offset + index == length {
                    return Err(libc::ENOENT);
                }
            }
            Err(libc::E2BIG)
        }
        _ => Err(libc::EOPNOTSUPP),
    }
}
