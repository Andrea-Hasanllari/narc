package db

import "context"

// IdleSlot is a PostgreSQL replication slot with nothing connected to it. The
// server keeps the WAL its user has not had yet, until the disk is full unless
// max_slot_wal_keep_size says otherwise.
type IdleSlot struct {
	Name      string `json:"name"`
	Type      string `json:"type"`       // physical | logical
	WALStatus string `json:"wal_status"` // reserved | extended | unreserved | lost
	KeepsWAL  int64  `json:"keeps_wal_bytes"`
}

// collectSlots finds the replicas that are gone. pg_stat_replication lists the
// connected ones only, so one that had dropped off was simply not there (F95). One
// that uses no slot leaves no trace on the server, and can't be missed.
//
// A slot that was never used keeps nothing, and is left out.
func (p *pgCollector) collectSlots(ctx context.Context, r *Report, standby bool) {
	rows, err := p.conn.Query(ctx,
		`SELECT slot_name, slot_type, coalesce(wal_status, ''),
		        greatest(coalesce(pg_wal_lsn_diff(CASE WHEN pg_is_in_recovery() THEN pg_last_wal_replay_lsn()
		                 ELSE pg_current_wal_lsn() END, restart_lsn), 0), 0)::bigint
		 FROM pg_replication_slots
		 WHERE NOT active AND NOT temporary AND (restart_lsn IS NOT NULL OR wal_status = 'lost')
		 ORDER BY slot_name`)
	if err != nil {
		r.NotChecked = append(r.NotChecked, refused("replication slots", err, ""))
		return
	}
	defer rows.Close()
	for rows.Next() {
		var s IdleSlot
		if err := rows.Scan(&s.Name, &s.Type, &s.WALStatus, &s.KeepsWAL); err != nil {
			r.NotChecked = append(r.NotChecked, refused("replication slots", err, ""))
			return
		}
		r.addSlot(s, standby)
	}
	if err := rows.Err(); err != nil {
		r.NotChecked = append(r.NotChecked, refused("replication slots", err, ""))
	}
}

// addSlot lists the slot and says what it means. A physical slot is a replica's or
// an archiver's, and those stay connected. A logical one may be read now and then,
// so it is a fault only once it keeps more than max_wal_size, the server's own
// line. On a standby an idle slot can be a copy, waiting for a failover.
func (r *Report) addSlot(s IdleSlot, standby bool) {
	r.IdleSlots = append(r.IdleSlots, s)
	if standby {
		return
	}
	text := "nothing is connected to replication slot " + s.Name
	fix := "start the replica or client that uses it; if that is gone for good: SELECT pg_drop_replication_slot('" + s.Name + "');"
	switch {
	case s.WALStatus == "lost":
		text = "replication slot " + s.Name + " has lost changes its user still needs"
		fix = "build that replica or client again, and drop the slot: SELECT pg_drop_replication_slot('" + s.Name + "');"
	case s.WALStatus == "unreserved":
		text += ", and the server is about to remove changes it still needs"
	case s.WALStatus == "extended":
		text += ", and the WAL kept for it has passed max_wal_size"
	case s.Type == "logical":
		r.NotChecked = append(r.NotChecked, Gap{
			What: "whether the client that reads replication slot " + s.Name + " is gone",
			Why:  "it is not connected now, and such a client may come only now and then",
		})
		return
	}
	r.flag(text, fix)
}
