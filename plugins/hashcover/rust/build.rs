fn main() {
    cxx_build::bridge("src/lib.rs")
        .flag_if_supported("-std=c++20")
        .compile("reckless_hashcover");
    for file in ["lib.rs", "policy.rs", "account.rs", "store.rs"] {
        println!("cargo::rerun-if-changed=src/{file}");
    }
}
