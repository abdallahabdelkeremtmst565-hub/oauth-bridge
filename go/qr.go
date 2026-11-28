package main

import (
	"errors"
	"strings"
)

// Tiny QR encoder: byte mode, error correction L, versions 1-10, mask 0.

type ecInfo struct {
	ec     int
	groups [][2]int // count, data codewords
}

var qrEC = map[int]ecInfo{
	1: {7, [][2]int{{1, 19}}}, 2: {10, [][2]int{{1, 34}}}, 3: {15, [][2]int{{1, 55}}},
	4: {20, [][2]int{{1, 80}}}, 5: {26, [][2]int{{1, 108}}}, 6: {18, [][2]int{{2, 68}}},
	7: {20, [][2]int{{2, 78}}}, 8: {24, [][2]int{{2, 97}}}, 9: {30, [][2]int{{2, 116}}},
	10: {18, [][2]int{{2, 68}, {2, 69}}},
}
var qrAlign = map[int][]int{
	1: {}, 2: {6, 18}, 3: {6, 22}, 4: {6, 26}, 5: {6, 30}, 6: {6, 34},
	7: {6, 22, 38}, 8: {6, 24, 42}, 9: {6, 26, 46}, 10: {6, 28, 50},
}

var gfExp [512]int
var gfLog [256]int

func init() {
	x := 1
	for i := 0; i < 255; i++ {
		gfExp[i] = x
		gfLog[x] = i
		x <<= 1
		if x&0x100 != 0 {
			x ^= 0x11D
		}
	}
	for i := 255; i < 512; i++ {
		gfExp[i] = gfExp[i-255]
	}
}

func rsEC(data []int, n int) []int {
	gen := []int{1}
	for i := 0; i < n; i++ {
		nxt := make([]int, len(gen)+1)
		for j, g := range gen {
			nxt[j] ^= g
			if g != 0 {
				nxt[j+1] ^= gfExp[gfLog[g]+i]
			}
		}
		gen = nxt
	}
	rem := make([]int, n)
	for _, b := range data {
		f := b ^ rem[0]
		rem = append(rem[1:], 0)
		if f != 0 {
			for j := 0; j < n; j++ {
				if gen[j+1] != 0 {
					rem[j] ^= gfExp[gfLog[gen[j+1]]+gfLog[f]]
				}
			}
		}
	}
	return rem
}

func qrMatrix(text string) ([][]bool, error) {
	data := []byte(text)
	ver := 0
	var info ecInfo
	capacity := 0
	for v := 1; v <= 10; v++ {
		info = qrEC[v]
		capacity = 0
		for _, g := range info.groups {
			capacity += g[0] * g[1]
		}
		lenBits := 8
		if v >= 10 {
			lenBits = 16
		}
		if 4+lenBits+8*len(data) <= capacity*8 {
			ver = v
			break
		}
	}
	if ver == 0 {
		return nil, errors.New("text too long for the built-in QR code")
	}
	var bits []int
	push := func(v, n int) {
		for i := n - 1; i >= 0; i-- {
			bits = append(bits, (v>>i)&1)
		}
	}
	push(4, 4)
	if ver < 10 {
		push(len(data), 8)
	} else {
		push(len(data), 16)
	}
	for _, b := range data {
		push(int(b), 8)
	}
	term := capacity*8 - len(bits)
	if term > 4 {
		term = 4
	}
	push(0, term)
	for len(bits)%8 != 0 {
		bits = append(bits, 0)
	}
	var cw []int
	for i := 0; i < len(bits); i += 8 {
		v := 0
		for _, b := range bits[i : i+8] {
			v = v<<1 | b
		}
		cw = append(cw, v)
	}
	pad := []int{0xEC, 0x11}
	for n := 0; len(cw) < capacity; n++ {
		cw = append(cw, pad[n%2])
	}
	var blocks [][]int
	pos := 0
	for _, g := range info.groups {
		for k := 0; k < g[0]; k++ {
			blocks = append(blocks, cw[pos:pos+g[1]])
			pos += g[1]
		}
	}
	var eccs [][]int
	maxLen := 0
	for _, b := range blocks {
		eccs = append(eccs, rsEC(b, info.ec))
		if len(b) > maxLen {
			maxLen = len(b)
		}
	}
	var final []int
	for i := 0; i < maxLen; i++ {
		for _, b := range blocks {
			if i < len(b) {
				final = append(final, b[i])
			}
		}
	}
	for i := 0; i < info.ec; i++ {
		for _, e := range eccs {
			final = append(final, e[i])
		}
	}
	var out []int
	for _, b := range final {
		for i := 7; i >= 0; i-- {
			out = append(out, (b>>i)&1)
		}
	}
	size := 17 + 4*ver
	m := make([][]int, size)
	fn := make([][]bool, size)
	for i := range m {
		m[i] = make([]int, size)
		fn[i] = make([]bool, size)
	}
	put := func(x, y, v int) { m[y][x] = v & 1; fn[y][x] = true }
	finder := func(cx, cy int) {
		for dy := -4; dy <= 4; dy++ {
			for dx := -4; dx <= 4; dx++ {
				x, y := cx+dx, cy+dy
				if x >= 0 && x < size && y >= 0 && y < size {
					d := max(abs(dx), abs(dy))
					v := 1
					if d == 2 || d == 4 {
						v = 0
					}
					put(x, y, v)
				}
			}
		}
	}
	finder(3, 3)
	finder(size-4, 3)
	finder(3, size-4)
	for i := 0; i < size; i++ {
		if !fn[i][6] {
			put(6, i, 1-i%2)
		}
		if !fn[6][i] {
			put(i, 6, 1-i%2)
		}
	}
	al := qrAlign[ver]
	for _, cy := range al {
		for _, cx := range al {
			last := al[len(al)-1]
			if (cx == 6 && cy == 6) || (cx == 6 && cy == last) || (cx == last && cy == 6) {
				continue
			}
			for dy := -2; dy <= 2; dy++ {
				for dx := -2; dx <= 2; dx++ {
					v := 1
					if max(abs(dx), abs(dy)) == 1 {
						v = 0
					}
					put(cx+dx, cy+dy, v)
				}
			}
		}
	}
	fmtData := 1 << 3 // level L, mask 0
	rem := fmtData
	for i := 0; i < 10; i++ {
		rem = (rem << 1) ^ ((rem >> 9) * 0x537)
	}
	fb := ((fmtData << 10) | rem) ^ 0x5412
	bit := func(v, i int) int { return (v >> i) & 1 }
	for i := 0; i < 6; i++ {
		put(8, i, bit(fb, i))
	}
	put(8, 7, bit(fb, 6))
	put(8, 8, bit(fb, 7))
	put(7, 8, bit(fb, 8))
	for i := 9; i < 15; i++ {
		put(14-i, 8, bit(fb, i))
	}
	for i := 0; i < 8; i++ {
		put(size-1-i, 8, bit(fb, i))
	}
	for i := 8; i < 15; i++ {
		put(8, size-15+i, bit(fb, i))
	}
	put(8, size-8, 1)
	if ver >= 7 {
		rem = ver
		for i := 0; i < 12; i++ {
			rem = (rem << 1) ^ ((rem >> 11) * 0x1F25)
		}
		vb := (ver << 12) | rem
		for i := 0; i < 18; i++ {
			a, b := size-11+i%3, i/3
			put(a, b, bit(vb, i))
			put(b, a, bit(vb, i))
		}
	}
	idx := 0
	for right := size - 1; right >= 1; right -= 2 {
		if right == 6 {
			right = 5
		}
		for vert := 0; vert < size; vert++ {
			for j := 0; j < 2; j++ {
				x := right - j
				y := vert
				if (right+1)&2 == 0 {
					y = size - 1 - vert
				}
				if !fn[y][x] && idx < len(out) {
					m[y][x] = out[idx]
					idx++
				}
			}
		}
	}
	res := make([][]bool, size)
	for y := 0; y < size; y++ {
		res[y] = make([]bool, size)
		for x := 0; x < size; x++ {
			v := m[y][x]
			if !fn[y][x] && (x+y)%2 == 0 {
				v ^= 1
			}
			res[y][x] = v == 1
		}
	}
	return res, nil
}

func abs(a int) int {
	if a < 0 {
		return -a
	}
	return a
}

// qrANSI renders for a terminal: half blocks on a white background (theme independent).
func qrANSI(text string) (string, error) {
	m, err := qrMatrix(text)
	if err != nil {
		return "", err
	}
	const quiet = 2
	n := len(m) + 2*quiet
	grid := make([][]bool, n)
	for i := range grid {
		grid[i] = make([]bool, n)
	}
	for y, row := range m {
		for x, v := range row {
			grid[y+quiet][x+quiet] = v
		}
	}
	if n%2 == 1 {
		grid = append(grid, make([]bool, n))
	}
	var lines []string
	for y := 0; y < len(grid); y += 2 {
		var sb strings.Builder
		sb.WriteString("\x1b[30;47m")
		for x := 0; x < n; x++ {
			t, b := grid[y][x], grid[y+1][x]
			switch {
			case t && b:
				sb.WriteString("\u2588")
			case t:
				sb.WriteString("\u2580")
			case b:
				sb.WriteString("\u2584")
			default:
				sb.WriteString(" ")
			}
		}
		sb.WriteString("\x1b[0m")
		lines = append(lines, sb.String())
	}
	return strings.Join(lines, "\n"), nil
}
