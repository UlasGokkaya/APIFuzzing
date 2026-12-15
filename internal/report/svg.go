package report

import (
	stdhtml "html"
	"html/template"
	"math"
	"strconv"
	"strings"
	"time"

	"apifuzz/internal/model"
)

// svg tag builders. Everything user-visible derived from report data is
// escaped; numbers are formatted in Go.

func histogramSVG(bounds []float64, counts []int) template.HTML {
	n := len(bounds)
	if n == 0 {
		return template.HTML(`<p class="empty">No latency histogram data.</p>`)
	}
	if len(counts) < n {
		padded := make([]int, n)
		copy(padded, counts)
		counts = padded
	}
	maxCount := 0
	for i := 0; i < n; i++ {
		if counts[i] > maxCount {
			maxCount = counts[i]
		}
	}
	yMax, ticks, step := niceScale(maxCount)

	const (
		w      = 760.0
		h      = 290.0
		left   = 54.0
		right  = 14.0
		top    = 18.0
		bottom = 68.0
	)
	plotW := w - left - right
	plotH := h - top - bottom

	var b strings.Builder
	b.WriteString(`<svg class="chart" viewBox="0 0 760 290" role="img" aria-label="Latency histogram" preserveAspectRatio="xMidYMid meet">`)

	// Horizontal grid lines and y-axis labels.
	for _, t := range ticks {
		y := top + plotH - (float64(t)/float64(yMax))*plotH
		b.WriteString(`<line class="grid" x1="` + f1(left) + `" y1="` + f1(y) + `" x2="` + f1(w-right) + `" y2="` + f1(y) + `"/>`)
		b.WriteString(`<text class="axis-label" x="` + f1(left-8) + `" y="` + f1(y+3.5) + `" text-anchor="end">` + strconv.Itoa(t) + `</text>`)
	}
	_ = step

	// Bars.
	slot := plotW / float64(n)
	barW := slot * 0.72
	if barW > 36 {
		barW = 36
	}
	for i := 0; i < n; i++ {
		label := bucketLabel(bounds[i], i == n-1)
		count := counts[i]
		hgt := 0.0
		if yMax > 0 {
			hgt = (float64(count) / float64(yMax)) * plotH
		}
		x := left + float64(i)*slot + (slot-barW)/2
		y := top + plotH - hgt
		class := "bar"
		if count == 0 {
			class = "bar zero"
			hgt = 0.5
			y = top + plotH - hgt
		}
		title := stdhtml.EscapeString(label + ": " + strconv.Itoa(count) + " requests")
		b.WriteString(`<rect class="` + class + `" x="` + f1(x) + `" y="` + f1(y) + `" width="` + f1(barW) + `" height="` + f1(hgt) + `" rx="2"><title>` + title + `</title></rect>`)

		// Rotated x-axis label.
		cx := left + (float64(i)+0.5)*slot
		b.WriteString(`<text class="axis-label" x="` + f1(cx) + `" y="` + f1(top+plotH+14) + `" text-anchor="end" transform="rotate(-35 ` + f1(cx) + ` ` + f1(top+plotH+14) + `)">` + stdhtml.EscapeString(label) + `</text>`)
	}

	// Axes.
	b.WriteString(`<line class="axis" x1="` + f1(left) + `" y1="` + f1(top) + `" x2="` + f1(left) + `" y2="` + f1(top+plotH) + `"/>`)
	b.WriteString(`<line class="axis" x1="` + f1(left) + `" y1="` + f1(top+plotH) + `" x2="` + f1(w-right) + `" y2="` + f1(top+plotH) + `"/>`)
	b.WriteString(`<text class="axis-title" x="` + f1(left) + `" y="12">Requests</text>`)
	b.WriteString(`</svg>`)
	return template.HTML(b.String())
}

func niceScale(maxVal int) (yMax int, ticks []int, step int) {
	if maxVal <= 0 {
		maxVal = 1
	}
	if maxVal <= 4 {
		step = 1
		yMax = maxVal
	} else {
		raw := float64(maxVal) / 4.0
		mag := math.Pow(10, math.Floor(math.Log10(raw)))
		norm := raw / mag
		var nice float64
		switch {
		case norm <= 1:
			nice = 1
		case norm <= 2:
			nice = 2
		case norm <= 5:
			nice = 5
		default:
			nice = 10
		}
		step = int(math.Ceil(nice * mag))
		if step < 1 {
			step = 1
		}
		yMax = int(math.Ceil(float64(maxVal)/float64(step))) * step
	}
	for t := 0; t <= yMax; t += step {
		ticks = append(ticks, t)
	}
	return yMax, ticks, step
}

func bucketLabel(bound float64, last bool) string {
	if last || math.IsInf(bound, 1) || bound >= math.MaxFloat64/2 {
		return ">10s"
	}
	return "<=" + strconv.FormatFloat(bound, 'f', -1, 64) + "ms"
}

func memorySVG(samples []model.MemSample) template.HTML {
	if len(samples) == 0 {
		return ""
	}
	mib := make([]float64, len(samples))
	minV, maxV := math.Inf(1), math.Inf(-1)
	for i, s := range samples {
		v := float64(s.Bytes) / (1024 * 1024)
		mib[i] = v
		if v < minV {
			minV = v
		}
		if v > maxV {
			maxV = v
		}
	}
	span := maxV - minV
	if span < 1 {
		// Give flat or tiny series a readable vertical range.
		pad := 1.0
		minV -= pad
		maxV += pad
	} else {
		pad := span * 0.1
		minV -= pad
		maxV += pad
	}
	if minV < 0 {
		minV = 0
	}
	if maxV <= minV {
		maxV = minV + 1
	}

	totalSec := 0.0
	if len(samples) > 1 {
		totalSec = samples[len(samples)-1].At.Sub(samples[0].At).Seconds()
	}
	if totalSec <= 0 {
		totalSec = 1
	}

	const (
		w      = 760.0
		h      = 250.0
		left   = 60.0
		right  = 18.0
		top    = 18.0
		bottom = 44.0
	)
	plotW := w - left - right
	plotH := h - top - bottom

	xAt := func(i int) float64 {
		if len(samples) == 1 {
			return left + plotW/2
		}
		sec := samples[i].At.Sub(samples[0].At).Seconds()
		if sec < 0 {
			sec = 0
		}
		return left + (sec/totalSec)*plotW
	}
	yAt := func(v float64) float64 {
		return top + plotH - ((v-minV)/(maxV-minV))*plotH
	}

	var b strings.Builder
	b.WriteString(`<svg class="chart" viewBox="0 0 760 250" role="img" aria-label="Memory usage over time" preserveAspectRatio="xMidYMid meet">`)

	// Y grid + labels.
	for i := 0; i <= 4; i++ {
		v := minV + (maxV-minV)*float64(i)/4.0
		y := yAt(v)
		b.WriteString(`<line class="grid" x1="` + f1(left) + `" y1="` + f1(y) + `" x2="` + f1(w-right) + `" y2="` + f1(y) + `"/>`)
		b.WriteString(`<text class="axis-label" x="` + f1(left-8) + `" y="` + f1(y+3.5) + `" text-anchor="end">` + f1(v) + `</text>`)
	}
	// X ticks: 0, 50%, 100% seconds.
	for i := 0; i <= 2; i++ {
		sec := totalSec * float64(i) / 2.0
		x := left + plotW*float64(i)/2.0
		b.WriteString(`<line class="tick" x1="` + f1(x) + `" y1="` + f1(top+plotH) + `" x2="` + f1(x) + `" y2="` + f1(top+plotH+5) + `"/>`)
		b.WriteString(`<text class="axis-label" x="` + f1(x) + `" y="` + f1(top+plotH+19) + `" text-anchor="middle">` + f1(sec) + `s</text>`)
	}

	// Polyline.
	var pts strings.Builder
	for i := range samples {
		if i > 0 {
			pts.WriteByte(' ')
		}
		pts.WriteString(f1(xAt(i)) + "," + f1(yAt(mib[i])))
	}
	b.WriteString(`<polyline class="mem-line" fill="none" points="` + pts.String() + `"/>`)
	for i := range samples {
		b.WriteString(`<circle class="mem-dot" cx="` + f1(xAt(i)) + `" cy="` + f1(yAt(mib[i])) + `" r="2.5"><title>` + f1(mib[i]) + ` MiB at ` + f1(samples[i].At.Sub(samples[0].At).Seconds()) + `s</title></circle>`)
	}

	b.WriteString(`<line class="axis" x1="` + f1(left) + `" y1="` + f1(top) + `" x2="` + f1(left) + `" y2="` + f1(top+plotH) + `"/>`)
	b.WriteString(`<line class="axis" x1="` + f1(left) + `" y1="` + f1(top+plotH) + `" x2="` + f1(w-right) + `" y2="` + f1(top+plotH) + `"/>`)
	b.WriteString(`<text class="axis-title" x="` + f1(left) + `" y="12">MiB</text>`)
	b.WriteString(`<text class="axis-title" x="` + f1(w-right) + `" y="` + f1(h-6) + `" text-anchor="end">seconds</text>`)
	b.WriteString(`</svg>`)
	return template.HTML(b.String())
}

func f1(v float64) string {
	return strconv.FormatFloat(v, 'f', 1, 64)
}

// formatDuration renders a human-friendly run duration.
func formatDuration(d time.Duration) string {
	if d <= 0 {
		return "0.0s"
	}
	if d >= time.Minute {
		m := int(d / time.Minute)
		rem := d - time.Duration(m)*time.Minute
		return strconv.Itoa(m) + "m " + strconv.FormatFloat(rem.Seconds(), 'f', 1, 64) + "s"
	}
	if d >= time.Second {
		return strconv.FormatFloat(d.Seconds(), 'f', 1, 64) + "s"
	}
	return strconv.FormatFloat(float64(d)/float64(time.Millisecond), 'f', 1, 64) + "ms"
}
