package pdf

import "strings"

// The part of WinAnsiEncoding that is not Latin-1.
var winAnsi = map[rune]byte{
	'€': 0x80, '‚': 0x82, 'ƒ': 0x83, '„': 0x84, '…': 0x85, '†': 0x86, '‡': 0x87, 'ˆ': 0x88, '‰': 0x89,
	'Š': 0x8a, '‹': 0x8b, 'Œ': 0x8c, 'Ž': 0x8e, '‘': 0x91, '’': 0x92, '“': 0x93, '”': 0x94, '•': 0x95,
	'–': 0x96, '—': 0x97, '˜': 0x98, '™': 0x99, 'š': 0x9a, '›': 0x9b, 'œ': 0x9c, 'ž': 0x9e, 'Ÿ': 0x9f,
}

// Letters of European names that the encoding does not have, by their plain form:
// a customer called Yıldız reads better as Yildiz than as Y?ld?z.
var plain = func() map[rune]rune {
	m := map[rune]rune{}
	for to, from := range map[rune]string{
		'A': "ĀĂĄ", 'a': "āăą", 'C': "ĆĈĊČ", 'c': "ćĉċč", 'D': "ĎĐ", 'd': "ďđ", 'E': "ĒĔĖĘĚ", 'e': "ēĕėęě",
		'G': "ĜĞĠĢ", 'g': "ĝğġģ", 'H': "ĤĦ", 'h': "ĥħ", 'I': "ĨĪĬĮİ", 'i': "ĩīĭįı", 'J': "Ĵ", 'j': "ĵ", 'K': "Ķ", 'k': "ķ",
		'L': "ĹĻĽĿŁ", 'l': "ĺļľŀł", 'N': "ŃŅŇ", 'n': "ńņň", 'O': "ŌŎŐ", 'o': "ōŏő", 'R': "ŔŖŘ", 'r': "ŕŗř",
		'S': "ŚŜŞȘ", 's': "śŝşș", 'T': "ŢŤŦȚ", 't': "ţťŧț", 'U': "ŨŪŬŮŰŲ", 'u': "ũūŭůűų", 'W': "Ŵ", 'w': "ŵ", 'Y': "Ŷ", 'y': "ŷ",
		'Z': "ŹŻ", 'z': "źż", '-': "‐‑−", ' ': "\u2002\u2003\u2009\u202f\t\n\r",
	} {
		for _, r := range from {
			m[r] = to
		}
	}
	return m
}()

// Signs that need another spelling.
var spelled = strings.NewReplacer("→", "›", "←", "‹", "≥", ">=", "≤", "<=", "≠", "!=", "≈", "~", "✓", "x", "′", "'", "″", "\"")

// encode turns text into the bytes of WinAnsiEncoding. Every byte it returns is 32
// or above; what the encoding does not have becomes a question mark, and what has
// no shape at all is dropped.
func encode(s string) []byte {
	out := make([]byte, 0, len(s))
	for _, r := range spelled.Replace(s) {
		if p, ok := plain[r]; ok {
			r = p
		}
		switch b, ok := winAnsi[r]; {
		case ok:
			out = append(out, b)
		case r < 32, r >= 127 && r < 0xa0, strings.ContainsRune("\u200b\u200c\u200d\u2060\ufeff\u00ad", r):
		case r <= 0xff:
			out = append(out, byte(r))
		default:
			out = append(out, '?')
		}
	}
	return out
}
