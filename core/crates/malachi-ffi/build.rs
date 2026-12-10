fn main() {
    let proto = "../../../proto/malachi.proto";
    println!("cargo:rerun-if-changed={proto}");
    let protoc = protoc_bin_vendored::protoc_bin_path().expect("find bundled protoc");
    prost_build::Config::new()
        .protoc_executable(protoc)
        .compile_protos(&[proto], &["../../../proto"])
        .expect("compile malachi.proto");
}
