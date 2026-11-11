//! Stamps the build with a build number and the commit it was built from; see
//! build-support/stamp.rs.

include!("../../build-support/stamp.rs");

fn main() {
    stamp();
}
