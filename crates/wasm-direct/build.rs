use std::env;

fn main() {
    // read environment variables
    let profile =
        env::var("PROFILE").expect("missing `PROFILE` environment variable");

    // propagate environment variables
    println!("cargo::rustc-env=PROFILE={profile}");
}
