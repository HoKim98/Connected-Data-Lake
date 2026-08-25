fn main() {
    #[cfg(feature = "epipe-parser")]
    ::lalrpop::process_src().unwrap();
}
