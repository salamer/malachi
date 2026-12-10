fn main() {
    let proto = "../../../proto/malachi.proto";
    println!("cargo:rerun-if-changed={proto}");
    prost_build::compile_protos(&[proto], &["../../../proto"])
        .expect("compile malachi.proto");
}
