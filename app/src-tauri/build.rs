fn main() {
    println!("cargo:rerun-if-changed=approute.exe.manifest");
    println!("cargo:rerun-if-env-changed=APPROUTE_REQUIRE_ADMIN");

    #[cfg(windows)]
    {
        let embed_admin = std::env::var("PROFILE").as_deref() == Ok("release")
            || std::env::var("APPROUTE_REQUIRE_ADMIN").as_deref() == Ok("1");
        let mut attrs = tauri_build::Attributes::new();
        if embed_admin {
            let manifest = include_str!("approute.exe.manifest");
            attrs = attrs
                .windows_attributes(tauri_build::WindowsAttributes::new().app_manifest(manifest));
        }
        tauri_build::try_build(attrs).expect("failed to run tauri-build");
    }

    #[cfg(not(windows))]
    {
        tauri_build::build();
    }
}
