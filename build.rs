fn main() {
    println!("cargo:rerun-if-changed=assets/dhcp-lens.ico");

    #[cfg(windows)]
    {
        let version = std::env::var("CARGO_PKG_VERSION").unwrap_or_else(|_| "0.0.0".to_string());
        let mut res = winres::WindowsResource::new();
        res.set_icon("assets/dhcp-lens.ico");
        res.set("ProductName", "DHCP Packet Analyzer");
        res.set("FileDescription", "DHCP packet analyzer");
        res.set("CompanyName", "DHCP Packet Analyzer");
        res.set("FileVersion", &format!("{version}.0"));
        res.set("ProductVersion", &version);
        res.set("LegalCopyright", "MIT License");
        if let Err(err) = res.compile() {
            println!("cargo:warning=无法写入 exe 图标资源：{err}");
        }
    }
}
