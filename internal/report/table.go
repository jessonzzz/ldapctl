// Package report renders command output.
package report

import (
	"fmt"
	"io"
	"strings"
)

// Table writes headers and rows as an aligned text table.
func Table(w io.Writer, headers []string, rows [][]string) error {
	if len(headers) == 0 {
		return nil
	}

	widths := make([]int, len(headers))
	for i, h := range headers {
		widths[i] = displayWidth(h)
	}
	for _, row := range rows {
		for i := range headers {
			if i < len(row) && displayWidth(row[i]) > widths[i] {
				widths[i] = displayWidth(row[i])
			}
		}
	}

	if _, err := fmt.Fprintln(w, joinPadded(headers, widths)); err != nil {
		return err
	}

	rule := make([]string, len(headers))
	for i := range headers {
		rule[i] = strings.Repeat("-", widths[i])
	}
	if _, err := fmt.Fprintln(w, joinPadded(rule, widths)); err != nil {
		return err
	}

	for _, row := range rows {
		if err := writeRow(w, row, headers, widths); err != nil {
			return err
		}
	}
	return nil
}

func writeRow(w io.Writer, row, headers []string, widths []int) error {
	cells := make([]string, len(headers))
	for i := range headers {
		if i < len(row) {
			cells[i] = row[i]
		}
	}
	_, err := fmt.Fprintln(w, joinPadded(cells, widths))
	return err
}

func joinPadded(cells []string, widths []int) string {
	var b strings.Builder
	for i, cell := range cells {
		if i > 0 {
			b.WriteString("  ")
		}
		b.WriteString(cell)
		if pad := widths[i] - displayWidth(cell); pad > 0 {
			b.WriteString(strings.Repeat(" ", pad))
		}
	}
	return strings.TrimRight(b.String(), " ")
}

// displayWidth counts CJK runes as two columns so mixed tables stay aligned.
func displayWidth(s string) int {
	width := 0
	for _, r := range s {
		if r >= 0x1100 && (r <= 0x115F || (r >= 0x2E80 && r <= 0xA4CF) ||
			(r >= 0xAC00 && r <= 0xD7A3) || (r >= 0xF900 && r <= 0xFAFF) ||
			(r >= 0xFE30 && r <= 0xFE6F) || (r >= 0xFF00 && r <= 0xFF60) ||
			(r >= 0xFFE0 && r <= 0xFFE6)) {
			width += 2
			continue
		}
		width++
	}
	return width
}
