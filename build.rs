fn main() {
    println!("cargo:rerun-if-changed=assets/dhcp-lens.ico");

    #[cfg(windows)]
    {
        let mut res = winres::WindowsResource::new();
        res.set_icon("assets/dhcp-lens.ico");
        res.set("ProductName", "DHCP Lens");
        res.set("FileDescription", "DHCP capture analyzer");
        res.set("LegalCopyright", "MIT License");
        if let Err(err) = res.compile() {
            println!("cargo:warning=无法写入 exe 图标资源：{err}");
        }
    }
}
