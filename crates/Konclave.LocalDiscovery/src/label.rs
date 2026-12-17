use crate::roster::RosterError;

/// Longest label, in characters, that a roster entry carries.
pub const MAX_LABEL_CHARACTERS: usize = 64;

const MAX_WORKSPACE_BYTES: usize = 4096;

/// A bounded, human-readable session name visible to every same-account session that
/// can read the roster.
///
/// Construction trims the value, collapses internal whitespace to single spaces, and
/// rejects control characters, so two labels compare equal exactly when an operator
/// would read them the same way apart from letter case.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionLabel(String);

impl SessionLabel {
    /// Validates and normalizes an adapter-supplied label.
    ///
    /// # Errors
    ///
    /// Returns [`RosterError::InvalidLabel`] when the value is empty after trimming,
    /// longer than [`MAX_LABEL_CHARACTERS`], or contains a control character.
    pub fn new(value: &str) -> Result<Self, RosterError> {
        if value.chars().any(char::is_control) {
            return Err(RosterError::InvalidLabel);
        }
        let normalized = value.split_whitespace().collect::<Vec<_>>().join(" ");
        let length = normalized.chars().count();
        if length == 0 || length > MAX_LABEL_CHARACTERS {
            return Err(RosterError::InvalidLabel);
        }
        Ok(Self(normalized))
    }

    /// Returns the normalized label text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub(crate) fn matches(&self, query: &str) -> bool {
        Self::new(query).is_ok_and(|query| query.0.to_lowercase() == self.0.to_lowercase())
    }
}

/// The working directory a session reported, used only to scope `local-auto-accept`.
///
/// It is never listed to other sessions. The service is responsible for passing a
/// canonical path so that one directory always produces one key.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct WorkspaceKey(String);

impl WorkspaceKey {
    /// Wraps a canonical working-directory path.
    ///
    /// # Errors
    ///
    /// Returns [`RosterError::InvalidWorkspace`] when the path is empty, longer than
    /// 4096 bytes, or contains a control character.
    pub fn new(path: &str) -> Result<Self, RosterError> {
        if path.is_empty() || path.len() > MAX_WORKSPACE_BYTES || path.chars().any(char::is_control)
        {
            return Err(RosterError::InvalidWorkspace);
        }
        Ok(Self(path.to_owned()))
    }

    /// Returns the path text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn labels_are_trimmed_collapsed_and_bounded() {
        let cases: &[(&str, Option<&str>)] = &[
            ("  api   server ", Some("api server")),
            ("docs", Some("docs")),
            ("", None),
            ("   ", None),
            ("tab\tinside", None),
            ("line\nbreak", None),
            ("bell\u{7}", None),
            (
                &"x".repeat(MAX_LABEL_CHARACTERS),
                Some(&"x".repeat(MAX_LABEL_CHARACTERS)),
            ),
            (&"x".repeat(MAX_LABEL_CHARACTERS + 1), None),
            (
                &"é".repeat(MAX_LABEL_CHARACTERS),
                Some(&"é".repeat(MAX_LABEL_CHARACTERS)),
            ),
        ];
        for (input, expected) in cases {
            let actual = SessionLabel::new(input).ok();
            assert_eq!(
                actual.as_ref().map(SessionLabel::as_str),
                *expected,
                "{input:?}"
            );
        }
    }

    #[test]
    fn label_matching_ignores_case_and_spacing_only() {
        let label = SessionLabel::new("API Server").unwrap();
        assert!(label.matches("api server"));
        assert!(label.matches("  API   SERVER "));
        assert!(!label.matches("api"));
        assert!(!label.matches(""));
    }

    #[test]
    fn workspaces_are_bounded() {
        assert!(WorkspaceKey::new("/home/user/project").is_ok());
        assert_eq!(WorkspaceKey::new(""), Err(RosterError::InvalidWorkspace));
        assert_eq!(
            WorkspaceKey::new("a\nb"),
            Err(RosterError::InvalidWorkspace)
        );
        assert!(WorkspaceKey::new(&"a".repeat(MAX_WORKSPACE_BYTES)).is_ok());
        assert_eq!(
            WorkspaceKey::new(&"a".repeat(MAX_WORKSPACE_BYTES + 1)),
            Err(RosterError::InvalidWorkspace)
        );
    }
}
