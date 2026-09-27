use polytime::Runtime;

fn main() {
    let path = std::env::args().nth(1).expect("PolyASM image path");
    let bytes = std::fs::read(path).expect("PolyASM image bytes");
    let image = Runtime::<(), (), (), ()>::default()
        .image(&bytes, Some(u64::from(u32::MAX)))
        .expect("linked PolyASM image");
    for record in [7872, 7873, 5240] {
        println!("{record}: {:?}", image.record_name(record));
    }
}
