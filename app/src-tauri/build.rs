fn main() {
    println!("cargo:rerun-if-changed=approute.exe.manifest");

    #[cfg(windows)]
    {
        let manifest = include_str!("approute.exe.manifest");
        let attrs = tauri_build::Attributes::new()
            .windows_attributes(tauri_build::WindowsAttributes::new().app_manifest(manifest));
        tauri_build::try_build(attrs).expect("failed to run tauri-build");
    }

    #[cfg(not(windows))]
    {
        tauri_build::build();
    }
}
