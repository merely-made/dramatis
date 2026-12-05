// Copyright 2026 Mark Alan Boykin
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
// SPDX-License-Identifier: MPL-2.0

//! A strict lexical check of XML Schema 1.1 `dateTimeStamp`.
//!
//! XML Schema 1.1 Part 2 §3.4.28 (`dateTimeStamp`: a `dateTime` whose
//! timezone is required) over §3.3.7's lexical space and the constraints of
//! §E.2: a day must exist in its month, `24:00:00` only with zero fractional
//! seconds, and a timezone offset of at most fourteen hours.

/// Whether `text` is in the lexical space of XML Schema 1.1 `dateTimeStamp`.
pub fn is_date_time_stamp(text: &str) -> bool {
    parse(text.as_bytes()).is_some()
}

fn parse(bytes: &[u8]) -> Option<()> {
    let mut at = Cursor { bytes, at: 0 };
    let leap = at.year()?;
    at.expect(b'-')?;
    let month = at.two_digits()?;
    at.expect(b'-')?;
    let day = at.two_digits()?;
    if !(1..=12).contains(&month) || day < 1 || day > days_in(month, leap) {
        return None;
    }
    at.expect(b'T')?;
    let hour = at.two_digits()?;
    at.expect(b':')?;
    let minute = at.two_digits()?;
    at.expect(b':')?;
    let second = at.two_digits()?;
    let fraction_is_zero = at.fraction()?;
    let end_of_day = hour == 24 && minute == 0 && second == 0 && fraction_is_zero;
    if (hour > 23 && !end_of_day) || minute > 59 || second > 59 {
        return None;
    }
    at.timezone()?;
    (at.at == bytes.len()).then_some(())
}

fn days_in(month: u32, leap: bool) -> u32 {
    match month {
        2 if leap => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

struct Cursor<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl Cursor<'_> {
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.at).copied()
    }

    fn expect(&mut self, byte: u8) -> Option<()> {
        (self.peek()? == byte).then(|| self.at += 1)
    }

    fn digits(&mut self) -> &[u8] {
        let start = self.at;
        while self.peek().is_some_and(|byte| byte.is_ascii_digit()) {
            self.at += 1;
        }
        &self.bytes[start..self.at]
    }

    fn two_digits(&mut self) -> Option<u32> {
        let digits = self.digits();
        if digits.len() != 2 {
            return None;
        }
        Some(u32::from(digits[0] - b'0') * 10 + u32::from(digits[1] - b'0'))
    }

    /// `-?([1-9][0-9]{3,}|0[0-9]{3})`; returns whether the year is a leap
    /// year (year 0000 is 1 BCE, a leap year, §D.2.1).
    fn year(&mut self) -> Option<bool> {
        if self.peek() == Some(b'-') {
            self.at += 1;
        }
        let digits = self.digits();
        if digits.len() < 4 || (digits.len() > 4 && digits[0] == b'0') {
            return None;
        }
        // 400 divides 10_000, so the last four digits decide.
        let last_four = digits[digits.len() - 4..]
            .iter()
            .fold(0_u32, |value, digit| value * 10 + u32::from(digit - b'0'));
        Some(last_four % 4 == 0 && (last_four % 100 != 0 || last_four % 400 == 0))
    }

    /// `(\.[0-9]+)?`; returns whether every fractional digit is zero.
    fn fraction(&mut self) -> Option<bool> {
        if self.peek() != Some(b'.') {
            return Some(true);
        }
        self.at += 1;
        let digits = self.digits();
        if digits.is_empty() {
            return None;
        }
        Some(digits.iter().all(|digit| *digit == b'0'))
    }

    /// `Z|(\+|-)((0[0-9]|1[0-3]):[0-5][0-9]|14:00)`, required.
    fn timezone(&mut self) -> Option<()> {
        match self.peek()? {
            b'Z' => {
                self.at += 1;
                Some(())
            },
            b'+' | b'-' => {
                self.at += 1;
                let hours = self.two_digits()?;
                self.expect(b':')?;
                let minutes = self.two_digits()?;
                (minutes <= 59 && (hours <= 13 || (hours == 14 && minutes == 0))).then_some(())
            },
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::is_date_time_stamp;

    #[test]
    fn valid_stamps_pass() {
        for text in [
            "2023-02-24T23:36:38Z",
            "2024-02-29T00:00:00Z",
            "2000-02-29T12:00:00.5+14:00",
            "-0001-12-31T23:59:59-13:59",
            "0000-02-29T00:00:00Z",
            "12345-01-01T00:00:00Z",
            "2023-01-01T24:00:00.000Z",
        ] {
            assert!(is_date_time_stamp(text), "{text}");
        }
    }

    #[test]
    fn invalid_stamps_fail() {
        for text in [
            "",
            "2023-02-24T23:36:38",
            "2023-02-24 23:36:38Z",
            "2023-02-24t23:36:38Z",
            "2023-02-24T23:36:38z",
            "2023-02-29T00:00:00Z",
            "1900-02-29T00:00:00Z",
            "2023-04-31T00:00:00Z",
            "2023-13-01T00:00:00Z",
            "2023-00-01T00:00:00Z",
            "2023-01-00T00:00:00Z",
            "2023-01-01T24:00:01Z",
            "2023-01-01T24:00:00.1Z",
            "2023-01-01T23:60:00Z",
            "2023-01-01T23:00:60Z",
            "2023-01-01T23:00:00.Z",
            "2023-01-01T23:00:00+14:01",
            "2023-01-01T23:00:00+1:00",
            "2023-01-01T23:00:00+01:60",
            "023-01-01T00:00:00Z",
            "02023-01-01T00:00:00Z",
            "+2023-01-01T00:00:00Z",
            "2023-1-01T00:00:00Z",
            "2023-01-01T00:00:00Z ",
            "２０２３-01-01T00:00:00Z",
        ] {
            assert!(!is_date_time_stamp(text), "{text}");
        }
    }
}
