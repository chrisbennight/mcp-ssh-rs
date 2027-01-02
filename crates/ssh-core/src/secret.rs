//! A wrapper that marks the places where a credential is used.
//!
//! The inner value cannot be reached without writing [`Secret::expose`], which
//! is greppable in review.

/// Holds a credential.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Secret<T>(T);

impl<T> Secret<T> {
    pub const fn new(value: T) -> Self {
        Self(value)
    }

    /// Yields the protected value.
    ///
    /// Named so that every place a secret leaves its wrapper is findable with a
    /// single search, which is the point of the type.
    pub const fn expose(&self) -> &T {
        &self.0
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn exposing_yields_the_value() {
        let secret = Secret::new(vec![1_u8, 2, 3]);
        assert_eq!(secret.expose(), &[1, 2, 3]);
    }
}
