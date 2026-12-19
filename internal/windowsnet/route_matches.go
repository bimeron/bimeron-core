package windowsnet

type RouteMatch struct {
	Prefix         string `json:"prefix"`
	InterfaceIndex uint32 `json:"interface_index"`
	NextHop        string `json:"next_hop"`
}

type RouteMatches struct {
	Entries  []RouteMatch `json:"entries"`
	Complete bool         `json:"complete"`
}
