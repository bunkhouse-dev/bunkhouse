package edit

import (
	"slices"
	"strings"
)

// flowItem is one item of a list written on one line, and where its text
// starts and ends in the line.
type flowItem struct {
	text       string
	start, end int
}

// flowList reads the list written on one line that opens at body[open],
// "[a, b]", followed by nothing or a comment. It reports false for any
// other shape: no "[" there, no "]" on the line, a quoted item, a nested
// list or mapping, or text after the list.
func flowList(body string, open int) (items []flowItem, closing int, ok bool) {
	if open >= len(body) || body[open] != '[' {
		return nil, 0, false
	}
	closing = strings.IndexByte(body[open:], ']')
	if closing < 0 {
		return nil, 0, false
	}
	closing += open
	list, rest := body[open+1:closing], strings.TrimSpace(body[closing+1:])
	if strings.ContainsAny(list, "[]{}\"'#") || (rest != "" && !strings.HasPrefix(rest, "#")) {
		return nil, 0, false
	}
	at := open + 1
	for part := range strings.SplitSeq(list, ",") {
		if text := strings.TrimSpace(part); text != "" {
			start := at + strings.Index(part, text)
			items = append(items, flowItem{text, start, start + len(text)})
		}
		at += len(part) + 1
	}
	return items, closing, true
}

// valueStart is the index in body of the value after key and its colon,
// past the spaces: where a list on one line opens.
func valueStart(body string, key int) int {
	after := key
	value := body[after:]
	return after + len(value) - len(strings.TrimLeft(value, " "))
}

// texts are the items' texts.
func texts(items []flowItem) []string {
	out := make([]string, len(items))
	for k, it := range items {
		out[k] = it.text
	}
	return out
}

// flowAdd returns body with item added to the list on one line that opens
// at body[open]; it reports false when the list has another shape. Only the
// item and one separator are added, and every other byte stays as it was,
// the spacing inside the list included: the separator is the list's own,
// the text between its first two items, or ", " when it has fewer. A list
// sorted by byte value stays sorted; any other order gets the item at its
// end. An item the list holds already leaves body as it was.
func flowAdd(body string, open int, item string) (string, bool) {
	items, closing, ok := flowList(body, open)
	if !ok {
		return "", false
	}
	have := texts(items)
	if slices.Contains(have, item) {
		return body, true
	}
	sep := ", "
	if len(items) > 1 {
		sep = body[items[0].end:items[1].start]
	}
	switch k, _ := slices.BinarySearch(have, item); {
	case len(items) == 0:
		// "[]", or only spaces between the brackets: the item goes
		// before the closing bracket.
		return body[:closing] + item + body[closing:], true
	case slices.IsSorted(have) && k < len(items):
		return body[:items[k].start] + item + sep + body[items[k].start:], true
	default:
		last := items[len(items)-1].end
		return body[:last] + sep + item + body[last:], true
	}
}

// flowRemove returns body with item taken out of the list on one line that
// opens at body[open], with the separator before it, or after it when it is
// first; every other byte stays as it was. found is false when the list
// does not hold the item, and ok false when the list has another shape.
func flowRemove(body string, open int, item string) (out string, found, ok bool) {
	items, _, ok := flowList(body, open)
	if !ok {
		return "", false, false
	}
	k := slices.Index(texts(items), item)
	switch {
	case k < 0:
		return body, false, true
	case len(items) == 1:
		return body[:items[0].start] + body[items[0].end:], true, true
	case k == 0:
		return body[:items[0].start] + body[items[1].start:], true, true
	default:
		return body[:items[k-1].end] + body[items[k].end:], true, true
	}
}
