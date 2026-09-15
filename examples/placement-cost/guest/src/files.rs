//! File adapters for real caller-supplied relations and delta batches. No
//! timing.
use crate::{
    durable::DurableReplica,
    engine::{self, Change, Delta, Row, Store, Table},
};
use std::{
    fs::{File, OpenOptions},
    io::{self, BufRead, BufReader, BufWriter, Write},
    path::Path,
};
fn invalid(s: impl ToString) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, s.to_string())
}
fn number<T: std::str::FromStr>(s: &str) -> io::Result<T> {
    s.parse().map_err(|_| invalid("invalid integer"))
}
fn key(s: &str) -> io::Result<Option<u64>> {
    if s == "NULL" {
        Ok(None)
    } else {
        number(s).map(Some)
    }
}
pub fn relation(reader: impl BufRead) -> io::Result<Table> {
    let mut t = Table::new();
    for (i, line) in reader.lines().enumerate() {
        let line = line?;
        let fields: Vec<_> = line.split('\t').collect();
        if fields.len() != 3 {
            return Err(invalid(format!(
                "relation line {} requires id, key or NULL, signed value",
                i + 1
            )));
        }
        let row = Row {
            id: number(fields[0])?,
            key: key(fields[1])?,
            value: number(fields[2])?,
        };
        if t.rows.contains_key(&row.id) {
            return Err(invalid(format!(
                "duplicate row identity on line {}",
                i + 1
            )));
        }
        t.put(row);
    }
    Ok(t)
}
pub fn changes(reader: impl BufRead) -> io::Result<Vec<Change>> {
    let mut out = Vec::new();
    for line in reader.lines() {
        let line = line?;
        let f: Vec<_> = line.split('\t').collect();
        if f.len() < 3 {
            return Err(invalid("delta line requires operation, table, id"));
        }
        let right = match f[1] {
            "left" => false,
            "right" => true,
            _ => return Err(invalid("table must be left or right")),
        };
        let id = number(f[2])?;
        out.push(match (f[0], f.len()) {
            ("upsert", 5) => Change::Upsert {
                right,
                row: Row {
                    id,
                    key: key(f[3])?,
                    value: number(f[4])?,
                },
            },
            ("delete", 3) => Change::Delete { right, id },
            _ => {
                return Err(invalid(
                    "upsert requires five fields; delete requires three",
                ));
            }
        });
    }
    Ok(out)
}
fn write_new(path: &str, bytes: &[u8]) -> io::Result<()> {
    let mut f = OpenOptions::new().write(true).create_new(true).open(path)?;
    f.write_all(bytes)?;
    f.sync_all()
}
pub fn command(args: &[String]) -> io::Result<bool> {
    match args.get(1).map(String::as_str) {
        Some("import-tsv") => {
            if args.len() != 5 {
                return Err(invalid(
                    "import-tsv LEFT.tsv RIGHT.tsv SNAPSHOT.pcd",
                ));
            }
            let mut s = Store::new();
            s.left = relation(BufReader::new(File::open(&args[2])?))?;
            s.right = relation(BufReader::new(File::open(&args[3])?))?;
            write_new(&args[4], &engine::encode(&s.snapshot()))?;
            println!(
                "imported {} left rows and {} right rows",
                s.left.rows.len(),
                s.right.rows.len()
            );
        }
        Some("make-delta") => {
            if args.len() != 7 {
                return Err(invalid(
                    "make-delta SEQUENCE PIPELINE MINIMUM CHANGES.tsv DELTA.pcd",
                ));
            }
            let d = Delta {
                sequence: number(&args[2])?,
                pipeline: number(&args[3])?,
                minimum: number(&args[4])?,
                changes: changes(BufReader::new(File::open(&args[5])?))?,
            };
            write_new(&args[6], &engine::encode(&d))?;
        }
        Some("init-store") => {
            if args.len() != 4 {
                return Err(invalid("init-store SNAPSHOT.pcd STORE_DIR"));
            }
            let bytes = std::fs::read(&args[2])?;
            let s =
                Store::from_snapshot(&engine::decode(&bytes).map_err(invalid)?)
                    .map_err(invalid)?;
            let r = DurableReplica::open(Path::new(&args[3]), Some(&s))?;
            println!("store sequence {}", r.state.sequence);
        }
        Some("apply-delta") => {
            if args.len() != 4 {
                return Err(invalid("apply-delta DELTA.pcd STORE_DIR"));
            }
            let d =
                engine::decode(&std::fs::read(&args[2])?).map_err(invalid)?;
            let mut r = DurableReplica::open(Path::new(&args[3]), None)?;
            let changed = r.commit(&d)?;
            println!("store sequence {}; applied={changed}", r.state.sequence);
        }
        Some("query-store") => {
            if args.len() != 5 {
                return Err(invalid(
                    "query-store STORE_DIR OUTPUT.tsv BATCH_ROWS",
                ));
            }
            let r = DurableReplica::open(Path::new(&args[2]), None)?;
            let f = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&args[3])?;
            let mut out = BufWriter::new(f);
            let count = r
                .state
                .join(number(&args[4])?, |batch| -> io::Result<()> {
                    for row in batch {
                        writeln!(
                            out,
                            "{}\t{}\t{}\t{}",
                            row.left_id, row.right_id, row.key, row.value
                        )?;
                    }
                    Ok(())
                })
                .map_err(|e| invalid(format!("join failed: {e:?}")))?;
            out.flush()?;
            out.get_ref().sync_all()?;
            println!("returned {count} rows; pipeline {}", r.state.pipeline);
        }
        _ => return Ok(false),
    }
    Ok(true)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn actual_bytes_define_the_relation() {
        let t = relation(&b"1\t7\t-2\n2\tNULL\t3\n"[..]).unwrap();
        assert_eq!(t.rows[&1].value, -2);
        assert_eq!(t.rows[&2].key, None);
        assert!(relation(&b"1\t7\t2\n1\t9\t3\n"[..]).is_err());
        assert!(relation(&b"1\t7\t2\textra\n"[..]).is_err());
    }
    #[test]
    fn changes_preserve_order_and_reject_ambiguous_table() {
        let x = changes(&b"delete\tleft\t1\nupsert\tright\t8\tNULL\t-3\n"[..])
            .unwrap();
        assert!(matches!(
            x[0],
            Change::Delete {
                right: false,
                id: 1
            }
        ));
        assert!(changes(&b"delete\tother\t1\n"[..]).is_err());
        assert!(changes(&b"delete\tleft\t1\textra\n"[..]).is_err());
    }
}
