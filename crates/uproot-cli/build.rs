//! Stamps uproot's executable with its version and manifest, so `uproot version` beside an
//! Uproot.exe of another build can say so, as the C# build did.

include!("../../build-support/stamp.rs");

fn main() {
    let stamp = stamp();
    println!("cargo:rerun-if-changed=app.manifest");

    let mut resource = winresource::WindowsResource::new();
    resource
        .set_icon("../uproot-egui/assets/app.ico")
        .set_manifest_file("app.manifest")
        .set("ProductName", "Uproot")
        .set("CompanyName", "Uproot")
        .set("FileDescription", "Uproot command line")
        .set("OriginalFilename", "uproot.com")
        .set("ProductVersion", &stamp.informational)
        .set_version_info(winresource::VersionInfo::FILEVERSION, stamp.file_version())
        .set_version_info(winresource::VersionInfo::PRODUCTVERSION, stamp.file_version());
    if let Err(error) = resource.compile() {
        panic!("could not embed the version: {error}");
    }
}
