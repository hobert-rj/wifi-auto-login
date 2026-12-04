fn main() {
    println!("cargo:rerun-if-changed=../../packaging/windows/wifi-auto-login.ico");
    println!("cargo:rerun-if-changed=ui/icon-256.png");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        let mut resource = winresource::WindowsResource::new();
        resource.set_icon("../../packaging/windows/wifi-auto-login.ico");
        resource.set("ProductName", "Wi-Fi Auto-Login");
        resource.set("FileDescription", "Wi-Fi Auto-Login GUI");
        if let Err(error) = resource.compile() {
            let host = std::env::var("HOST").unwrap_or_default();
            let target = std::env::var("TARGET").unwrap_or_default();
            if host == target {
                panic!("failed to embed Windows resources: {error}");
            }
            println!("cargo:warning=could not embed Windows resources while cross-compiling: {error}");
        }
    }
    slint_build::compile("ui/app.slint").expect("failed to compile ui/app.slint");
}
