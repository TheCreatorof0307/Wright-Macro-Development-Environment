pub mod python;

#[cfg(feature = "julia")]
pub mod julia {
    // JuliaCall bindings will go here
}

#[cfg(feature = "go")]
pub mod go {
    // CGo interface definitions will go here
}
