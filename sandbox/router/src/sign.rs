//! Signing a request the way AWS services want it (Signature Version 4), which
//! S3-compatible stores take too.
//!
//! The caller signs with keys that mean nothing; the router drops that signature and
//! signs again with the real ones. The body is not part of the signature unless the
//! caller sent its hash, so it can still be passed along as it arrives.

use std::time::{SystemTime, UNIX_EPOCH};

use ring::{digest, hmac};
use serde::Deserialize;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Aws {
    access_key_file: String,
    secret_key_file: String,
    region: String,
    /// Such as `s3`.
    service: String,
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn mac(key: &[u8], text: &str) -> Vec<u8> {
    hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, key), text.as_bytes())
        .as_ref()
        .to_vec()
}

/// Writes text so that it stands for itself in a URL, as AWS spells it.
pub fn escaped(text: &str) -> String {
    let mut out = String::new();
    for byte in text.bytes() {
        if byte.is_ascii_alphanumeric() || b"-_.~".contains(&byte) {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

fn unescaped(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while at < bytes.len() {
        let escape = (bytes[at] == b'%')
            .then(|| text.get(at + 1..at + 3))
            .flatten()
            .and_then(|digits| u8::from_str_radix(digits, 16).ok());
        match escape {
            Some(byte) => {
                out.push(byte);
                at += 3;
            }
            None => {
                out.push(bytes[at]);
                at += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// The query with every name and value spelled one way, in order.
fn canonical_query(query: &str) -> String {
    let mut pairs: Vec<(String, String)> = query
        .split('&')
        .filter(|pair| !pair.is_empty())
        .map(|pair| {
            let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
            (escaped(&unescaped(name)), escaped(&unescaped(value)))
        })
        .collect();
    pairs.sort();
    let pairs: Vec<String> = pairs
        .iter()
        .map(|(name, value)| format!("{name}={value}"))
        .collect();
    pairs.join("&")
}

/// Date and time as `20260102T030405Z`, from seconds since 1970.
fn timestamp(seconds: u64) -> String {
    let days = (seconds / 86400) as i64;
    let (hour, minute, second) = (seconds % 86400 / 3600, seconds % 3600 / 60, seconds % 60);
    // Days to a date in the calendar in use today.
    let shifted = days + 719_468;
    let era = shifted.div_euclid(146_097);
    let day_of_era = shifted.rem_euclid(146_097);
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_shifted = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_shifted + 2) / 5 + 1;
    let month = if month_shifted < 10 {
        month_shifted + 3
    } else {
        month_shifted - 9
    };
    let year = year_of_era + era * 400 + i64::from(month <= 2);
    format!("{year:04}{month:02}{day:02}T{hour:02}{minute:02}{second:02}Z")
}

/// One request as it will be sent, less its body.
pub struct Signed<'a> {
    pub method: &'a str,
    pub host: &'a str,
    pub path: &'a str,
    pub query: &'a str,
    /// The `x-amz-...` headers the caller sent, lower case, less the date.
    pub amz_headers: Vec<(String, String)>,
}

impl Aws {
    /// The headers to add: the date, the body's hash unless the caller gave one, and the
    /// signature.
    pub fn sign(&self, request: Signed) -> Result<Vec<(&'static str, String)>, String> {
        let read = |file: &str| {
            std::fs::read_to_string(file)
                .map(|text| text.trim().to_string())
                .map_err(|error| error.to_string())
        };
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|error| error.to_string())?
            .as_secs();
        self.sign_at(
            request,
            &read(&self.access_key_file)?,
            &read(&self.secret_key_file)?,
            now,
        )
    }

    fn sign_at(
        &self,
        request: Signed,
        access_key: &str,
        secret_key: &str,
        now: u64,
    ) -> Result<Vec<(&'static str, String)>, String> {
        let time = timestamp(now);
        let date = &time[..8];
        let mut headers = request.amz_headers;
        let body_hash = match headers
            .iter()
            .find(|(name, _)| name == "x-amz-content-sha256")
        {
            Some((_, hash)) if hash.starts_with("STREAMING-") => {
                return Err("a body signed piece by piece cannot be signed again".into())
            }
            Some((_, hash)) => hash.clone(),
            None => "UNSIGNED-PAYLOAD".to_string(),
        };
        headers.retain(|(name, _)| name != "x-amz-content-sha256");
        headers.push(("x-amz-content-sha256".into(), body_hash.clone()));
        headers.push(("x-amz-date".into(), time.clone()));
        headers.push(("host".into(), request.host.to_string()));
        headers.sort();
        let canonical_headers: String = headers
            .iter()
            .map(|(name, value)| format!("{name}:{}\n", value.trim()))
            .collect();
        let names: Vec<&str> = headers.iter().map(|(name, _)| name.as_str()).collect();
        let signed_headers = names.join(";");
        let canonical = format!(
            "{}\n{}\n{}\n{canonical_headers}\n{signed_headers}\n{body_hash}",
            request.method,
            request.path,
            canonical_query(request.query),
        );
        let scope = format!("{date}/{}/{}/aws4_request", self.region, self.service);
        let to_sign = format!(
            "AWS4-HMAC-SHA256\n{time}\n{scope}\n{}",
            hex(digest::digest(&digest::SHA256, canonical.as_bytes()).as_ref())
        );
        let mut key = mac(format!("AWS4{secret_key}").as_bytes(), date);
        for part in [self.region.as_str(), self.service.as_str(), "aws4_request"] {
            key = mac(&key, part);
        }
        let signature = hex(&mac(&key, &to_sign));
        Ok(vec![
            ("x-amz-date", time),
            ("x-amz-content-sha256", body_hash),
            (
                "authorization",
                format!(
                    "AWS4-HMAC-SHA256 Credential={access_key}/{scope}, SignedHeaders={signed_headers}, Signature={signature}"
                ),
            ),
        ])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates_are_written_as_aws_wants_them() {
        assert_eq!(timestamp(0), "19700101T000000Z");
        assert_eq!(timestamp(1_369_353_600), "20130524T000000Z");
        assert_eq!(timestamp(1_709_251_199), "20240229T235959Z");
    }

    /// The first example of Amazon's own description of the signature for S3: a GET of
    /// part of an object.
    #[test]
    fn signs_as_amazons_example_does() {
        let aws = Aws {
            access_key_file: String::new(),
            secret_key_file: String::new(),
            region: "us-east-1".into(),
            service: "s3".into(),
        };
        let empty = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        let signed = aws
            .sign_at(
                Signed {
                    method: "GET",
                    host: "examplebucket.s3.amazonaws.com",
                    path: "/test.txt",
                    query: "",
                    amz_headers: vec![("x-amz-content-sha256".into(), empty.into())],
                },
                "AKIAIOSFODNN7EXAMPLE",
                "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
                1_369_353_600,
            )
            .unwrap();
        // Amazon's example also signs a `range` header, which this never does, so the
        // signature differs; what is checked is everything that leads up to it.
        let authorization = &signed[2].1;
        assert!(authorization.starts_with(
            "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request, \
             SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature="
        ));
        assert_eq!(signed[0], ("x-amz-date", "20130524T000000Z".to_string()));
    }

    /// Amazon's example of listing a bucket, which signs exactly what this does.
    #[test]
    fn the_signature_matches_amazons_for_a_listing() {
        let aws = Aws {
            access_key_file: String::new(),
            secret_key_file: String::new(),
            region: "us-east-1".into(),
            service: "s3".into(),
        };
        let empty = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        let signed = aws
            .sign_at(
                Signed {
                    method: "GET",
                    host: "examplebucket.s3.amazonaws.com",
                    path: "/",
                    query: "max-keys=2&prefix=J",
                    amz_headers: vec![("x-amz-content-sha256".into(), empty.into())],
                },
                "AKIAIOSFODNN7EXAMPLE",
                "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
                1_369_353_600,
            )
            .unwrap();
        assert!(signed[2].1.ends_with(
            "Signature=34b48302e7b5fa45bde8084f4b7868a86f0a534bc59db6670ed5711ef69dc6f7"
        ));
    }

    #[test]
    fn a_query_is_put_in_one_spelling_and_order() {
        assert_eq!(canonical_query("b=2&a=x%20y&c"), "a=x%20y&b=2&c=");
        assert_eq!(canonical_query("k=a+b&k=%7e"), "k=a%2Bb&k=~");
    }

    #[test]
    fn a_body_signed_in_pieces_is_refused() {
        let aws = Aws {
            access_key_file: String::new(),
            secret_key_file: String::new(),
            region: "r".into(),
            service: "s3".into(),
        };
        let request = Signed {
            method: "PUT",
            host: "h",
            path: "/k",
            query: "",
            amz_headers: vec![(
                "x-amz-content-sha256".into(),
                "STREAMING-AWS4-HMAC-SHA256-PAYLOAD".into(),
            )],
        };
        assert!(aws.sign_at(request, "a", "s", 0).is_err());
    }
}
