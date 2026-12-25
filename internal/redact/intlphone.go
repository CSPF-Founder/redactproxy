package redact

import (
	"regexp"
	"strings"
)

// Hand-rolled international phone number validation, deliberately NOT a
// full libphonenumber-equivalent dependency. A "find numbers in free
// text" API needs a permissive candidate regex plus validation anyway
// (see phoneDetector's doc comment on the loose-candidate/precise-Go-
// side-check split), so the actual work a heavyweight metadata dependency
// would add on top is just the final Parse/IsValidNumber step, not
// worth a large dependency for, given this project's preference to keep
// the dependency footprint small.
//
// This trades per-country precision (real libphonenumber knows the exact
// National Significant Number length for every region, plus area-code
// structure) for a much smaller, self-contained check: is the "+"-
// prefixed candidate's calling code a REAL, ITU-T-assigned one, and is
// what follows a plausible subscriber-number length. That's meaningfully
// more precise than shape-only (a bare digit-count regex), while staying
// dependency-free, using the same "curated reference table, not a live spec"
// approach already used for domain suffixes (tlds.go).
//
// Known imprecision, accepted deliberately: this does not validate the
// exact National Significant Number length per region (e.g. it accepts
// any length in [minNationalDigits, maxNationalDigits] for every country
// alike, when real rules vary: a UK number is always 10 digits after
// "44", a few small nations use far shorter numbers). This can pass a
// small number of not-quite-real numbers and, at the edges, reject a
// small number of real short ones. Consistent with this package's
// existing tradeoffs (see the ccTLD collision and PAN-checksum notes):
// erring toward over-redaction of plausible-looking candidates is the
// safer failure mode for a tool whose job is not letting real PII
// through.

const (
	minNationalDigits = 6
	maxNationalDigits = 12
)

// callingCodes is a curated set of real ITU-T E.164 country calling
// codes (1-3 digits). E.164 codes are allocated to be prefix-free (no
// valid code is a prefix of another), so matching longest-first and
// stopping at the first hit is safe and unambiguous.
var callingCodes = buildCallingCodes()

func buildCallingCodes() map[string]bool {
	// Zone 1 (NANP) is deliberately excluded; phoneRe/phoneDetector
	// already fully owns NANP-shaped numbers, with tighter formatting
	// (exact 3-3-4 grouping) than this package's generic bounds would
	// give; excluding "1" here avoids the two detectors fighting over
	// the same numbers with two different quality bars.
	codes := []string{
		// Zone 2: Africa + a few others
		"20", "27",
		"211", "212", "213", "216", "218", "220", "221", "222", "223", "224",
		"225", "226", "227", "228", "229", "230", "231", "232", "233", "234",
		"235", "236", "237", "238", "239", "240", "241", "242", "243", "244",
		"245", "246", "247", "248", "249", "250", "251", "252", "253", "254",
		"255", "256", "257", "258", "260", "261", "262", "263", "264", "265",
		"266", "267", "268", "269",
		// Zone 3/4: Europe
		"30", "31", "32", "33", "34", "36", "39", "40", "41", "43", "44", "45",
		"46", "47", "48", "49",
		"350", "351", "352", "353", "354", "355", "356", "357", "358", "359",
		"370", "371", "372", "373", "374", "375", "376", "377", "378", "379",
		"380", "381", "382", "383", "385", "386", "387", "389",
		"420", "421", "423",
		// Zone 5: Central/South America
		"51", "52", "53", "54", "55", "56", "57", "58",
		"590", "591", "592", "593", "594", "595", "596", "597", "598", "599",
		// Zone 6: Southeast Asia / Oceania
		"60", "61", "62", "63", "64", "65", "66",
		"670", "672", "673", "674", "675", "676", "677", "678", "679", "680",
		"681", "682", "683", "685", "686", "687", "688", "689", "690", "691",
		"692",
		// Zone 7: Russia/Kazakhstan
		"7",
		// Zone 8: East Asia
		"81", "82", "84", "86",
		"850", "852", "853", "855", "856", "880", "886",
		// Zone 9: South/West Asia, Middle East
		"90", "91", "92", "93", "94", "95", "98",
		"960", "961", "962", "963", "964", "965", "966", "967", "968", "970",
		"971", "972", "973", "974", "975", "976", "977",
		"992", "993", "994", "995", "996", "998",
	}
	m := make(map[string]bool, len(codes))
	for _, c := range codes {
		m[c] = true
	}
	return m
}

// splitCallingCode tries the longest match first (3 digits, then 2, then
// 1) against callingCodes, since E.164 codes are prefix-free. digits must
// contain ONLY '0'-'9' (no leading "+"). Returns ok=false if no real
// calling code matches.
func splitCallingCode(digits string) (cc string, rest string, ok bool) {
	for length := 3; length >= 1; length-- {
		if len(digits) <= length {
			continue
		}
		candidate := digits[:length]
		if callingCodes[candidate] {
			return candidate, digits[length:], true
		}
	}
	return "", "", false
}

// nationalLen is the length of the national number, shortest and longest,
// in the countries where it is fixed or has a narrow range. Digits past it
// are not part of the number ("+91 98450 12345 2 times"), and fewer are no
// number at all ("+49152 65535 tcp").
var nationalLen = map[string][2]int{
	"7": {10, 10}, "20": {8, 10}, "27": {9, 9}, "30": {10, 10}, "31": {9, 9}, "32": {8, 9}, "33": {9, 9}, "34": {9, 9}, "36": {8, 9},
	"39": {6, 11}, "40": {9, 9}, "41": {9, 9}, "43": {7, 12}, "44": {9, 10}, "45": {8, 8}, "46": {7, 9}, "47": {8, 8}, "48": {9, 9}, "49": {7, 11},
	"51": {8, 9}, "52": {10, 10}, "54": {10, 11}, "55": {10, 11}, "56": {9, 9}, "57": {8, 10}, "58": {10, 10}, "60": {8, 10}, "61": {9, 9},
	"62": {8, 12}, "63": {8, 10}, "64": {8, 10}, "65": {8, 8}, "66": {8, 9}, "81": {9, 10}, "82": {8, 10}, "84": {9, 10}, "86": {10, 11},
	"90": {10, 10}, "91": {10, 10}, "92": {9, 10}, "93": {9, 9}, "94": {9, 9}, "95": {7, 10}, "98": {10, 10}, "212": {9, 9}, "213": {8, 9},
	"233": {9, 9}, "234": {8, 10}, "254": {9, 10}, "351": {9, 9}, "352": {6, 9}, "353": {7, 9}, "358": {6, 10}, "359": {8, 9}, "370": {8, 8},
	"371": {8, 8}, "372": {7, 8}, "380": {9, 9}, "381": {8, 9}, "385": {8, 9}, "420": {9, 9}, "421": {9, 9}, "852": {8, 8}, "880": {8, 10},
	"886": {8, 9}, "961": {7, 8}, "962": {8, 9}, "965": {8, 8}, "966": {9, 9}, "968": {8, 8}, "971": {8, 9}, "972": {8, 9}, "973": {8, 8},
	"974": {8, 8}, "977": {8, 10},
}

// extensionRe is an extension right behind a number: "x12".
var extensionRe = regexp.MustCompile(`^[xX]\d{0,6}(?:[^A-Za-z0-9]|$)`)

// intlPhoneEnd returns where the number that starts at start ends, given
// where the candidate does. The candidate takes in whatever digits follow:
// a count, a date, the start of an address.
func intlPhoneEnd(text string, start, end int) int {
	for {
		val := text[start:end]
		sep := strings.LastIndexAny(val, " \t().-")
		if sep <= 0 {
			return end // one run of digits, nothing to cut at
		}
		cc, national, ok := splitCallingCode(stripNonDigits(strings.Replace(val, "(0)", "", 1)))
		most := nationalLen[cc][1]
		cut := ok && most > 0 && len(national) > most
		if end < len(text) && isAlnumByte(text[end]) && !extensionRe.MatchString(text[end:]) || end+1 < len(text) && text[end] == ':' && isAlnumByte(text[end+1]) {
			cut = true // the last digits are the start of something else
		}
		if !cut {
			return end
		}
		end = start + len(strings.TrimRight(val[:sep], " \t().-"))
	}
}

// parseIntlPhone validates a "+"-prefixed candidate and, if it's a
// plausible non-NANP international number, returns the real calling code
// and the subscriber digits separately (never combined; the caller
// needs them apart to preserve the calling code and tokenize only the
// subscriber portion).
func parseIntlPhone(candidate string) (cc string, subscriber string, ok bool) {
	if !strings.HasPrefix(candidate, "+") {
		return "", "", false
	}
	// Without the trunk zero, which is not dialled from abroad.
	digits := stripNonDigits(strings.Replace(candidate[1:], "(0)", "", 1))
	cc, rest, ok := splitCallingCode(digits)
	if !ok {
		return "", "", false
	}
	least, most := minNationalDigits, maxNationalDigits
	if n, ok := nationalLen[cc]; ok {
		least, most = n[0], n[1]
		if cc == "49" && rest[0] == '1' {
			least = 10 // a mobile number
		}
	}
	if len(rest) < least || len(rest) > most {
		return "", "", false
	}
	if isDegenerateDigitRun(rest) {
		return "", "", false // e.g. "+44 000000000": placeholder, not real
	}
	return cc, rest, true
}

func stripNonDigits(s string) string {
	var sb strings.Builder
	sb.Grow(len(s))
	for _, r := range s {
		if r >= '0' && r <= '9' {
			sb.WriteRune(r)
		}
	}
	return sb.String()
}
