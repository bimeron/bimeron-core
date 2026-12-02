package control

import "fmt"

// Stable wire identifiers correspond to the shared catalogue in docs.
var diagnosticNames = [...]string{
	"misis.ru",
	"mipt.ru",
	"mai.ru",
	"mephi.ru",
	"bmstu.ru",
	"mirea.ru",
	"hse.ru",
	"itmo.ru",
	"etu.ru",
	"sfu-kras.ru",
	"omgtu.ru",
	"pstu.ru",
	"vvsu.ru",
	"dvfu.ru",
	"ssau.ru",
	"ksu.ru",
	"mospolytech.ru",
	"kizhi.karelia.ru",
	"polymus.ru",
	"museum-kam.ru",
	"arcticmuseum.ru",
	"darwinmuseum.ru",
	"shm.ru",
	"rusmuseum.ru",
	"spbu.ru",
	"msu.ru",
	"nsu.ru",
	"tsu.ru",
	"tpu.ru",
	"urfu.ru",
	"sfedu.ru",
	"sibfu.ru",
}

func slotName(index int, id string) string {
	if index < 0 || index >= seriesSlots {
		return ""
	}
	for _, n := range []int{index, index + seriesSlots} {
		if id == fmt.Sprintf("dns-a-%02d", n+1) {
			return diagnosticNames[n]
		}
	}
	return ""
}
