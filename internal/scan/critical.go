package scan

import "github.com/Dany-Pereira/bindscope/internal/policy"

// builtinCritical is the public list of well-known data-store and admin
// ports. A policy file can extend it (critical_ports.add) or remove entries
// (critical_ports.remove).
var builtinCritical = map[uint16]string{
	1433:  "mssql",
	1521:  "oracle-db",
	2181:  "zookeeper",
	2375:  "docker-api-unauthenticated",
	2379:  "etcd-client",
	2380:  "etcd-peer",
	3306:  "mysql",
	3389:  "rdp",
	4222:  "nats",
	5432:  "postgresql",
	5601:  "kibana",
	5672:  "amqp",
	5900:  "vnc",
	5984:  "couchdb",
	6379:  "redis",
	7474:  "neo4j-http",
	7687:  "neo4j-bolt",
	8086:  "influxdb",
	8123:  "clickhouse-http",
	8500:  "consul-http",
	9000:  "clickhouse-native/minio/php-fpm",
	9042:  "cassandra",
	9092:  "kafka",
	9200:  "elasticsearch-http",
	9300:  "elasticsearch-transport",
	9443:  "portainer",
	10000: "webmin",
	11211: "memcached",
	15672: "rabbitmq-management",
	26379: "redis-sentinel",
	27017: "mongodb",
	27018: "mongodb-shard",
}

// CriticalSet maps a port to a service label.
type CriticalSet map[uint16]string

// BuiltinCritical returns a copy of the built-in list.
func BuiltinCritical() CriticalSet {
	out := make(CriticalSet, len(builtinCritical))
	for p, l := range builtinCritical {
		out[p] = l
	}
	return out
}

// CriticalFor applies policy overrides to the built-in list.
func CriticalFor(p *policy.Policy) CriticalSet {
	set := BuiltinCritical()
	if p == nil {
		return set
	}
	for _, port := range p.CriticalRemove {
		delete(set, port)
	}
	for _, c := range p.CriticalAdd {
		set[c.Port] = c.Label
	}
	return set
}
