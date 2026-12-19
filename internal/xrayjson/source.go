package xrayjson

import "bytes"

// normalizeSource makes a private, same-width view of JSONC. The caller still
// owns the original bytes. Keeping token offsets avoids joining adjacent
// tokens when an intervening comment is removed.
func normalizeSource(source []byte) ([]byte, bool) {
	data := bytes.Clone(source)
	if bytes.HasPrefix(data, []byte{0xef, 0xbb, 0xbf}) {
		copy(data, "   ")
	}
	var previous byte
	comma := -1
	for i := 0; i < len(data); i++ {
		switch data[i] {
		case ' ', '\t', '\r', '\n':
			continue
		case '"':
			comma = -1
			for i++; i < len(data) && data[i] != '"'; i++ {
				if data[i] == '\\' {
					i++
				}
			}
			if i >= len(data) {
				return nil, false
			}
			previous = '"'
			continue
		case '/':
			if i+1 >= len(data) {
				return nil, false
			}
			switch data[i+1] {
			case '/':
				for ; i < len(data) && data[i] != '\r' && data[i] != '\n'; i++ {
					data[i] = ' '
				}
				if i == len(data) {
					return data, true
				}
			case '*':
				end := bytes.Index(data[i+2:], []byte("*/"))
				if end < 0 {
					return nil, false
				}
				end += i + 4
				for ; i < end; i++ {
					if data[i] != '\r' && data[i] != '\n' {
						data[i] = ' '
					}
				}
				i--
			default:
				return nil, false
			}
			continue
		case ',':
			comma = -1
			switch previous {
			case '"', '}', ']', 'e', 'l', '0', '1', '2', '3', '4', '5', '6', '7', '8', '9':
				comma = i
			}
		case '}', ']':
			if comma >= 0 {
				data[comma] = ' '
			}
			comma = -1
		default:
			comma = -1
		}
		previous = data[i]
	}
	return data, true
}
