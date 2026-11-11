//! Stamps the window's executable with its version, icon and manifest, so Explorer, Apps &
//! Features and BuildInfo::from_file all see the same build the C# version would have shown.

include!("../../build-support/stamp.rs");

fn main() {
    let stamp = stamp();
    println!("cargo:rerun-if-changed=assets/app.ico");
    println!("cargo:rerun-if-changed=app.manifest");

    let mut resource = winresource::WindowsResource::new();
    resource
        .set_icon("assets/app.ico")
        .set_manifest_file("app.manifest")
        .set("ProductName", "Uproot")
        .set("CompanyName", "Uproot")
        .set("FileDescription", "Uproot")
        .set("OriginalFilename", "Uproot.exe")
        .set("ProductVersion", &stamp.informational)
        .set_version_info(winresource::VersionInfo::FILEVERSION, stamp.file_version())
        .set_version_info(winresource::VersionInfo::PRODUCTVERSION, stamp.file_version());
    if let Err(error) = resource.compile() {
        panic!("could not embed the icon and version: {error}");
    }
}
