package powerdhistory

import (
	"encoding/binary"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fixtureRecord is one message for buildASL to write. A kv entry whose value is nil is written with a zero value reference, as asl_file.c does for a key set without a value.
type fixtureRecord struct {
	time    int64
	message string
	kv      []fixtureKV
}

type fixtureKV struct {
	key   string
	value *string
}

func kv(key, value string) fixtureKV { return fixtureKV{key: key, value: &value} }

// buildASL writes records as a version 2 ASL store file in the layout asl_file.h describes: an 80 byte header, then for each message its string records followed by the message record, with each message's next field pointing at the following message. Strings of up to 7 bytes are stored inline in the reference, longer ones as string records, as asl_file.c does. It returns the file and the offset of each message record.
func buildASL(records []fixtureRecord) ([]byte, []int) {
	buf := make([]byte, aslHeaderLen)
	copy(buf, aslCookie)
	binary.BigEndian.PutUint32(buf[12:], 2)

	strRef := func(s string) uint64 {
		if len(s) <= 7 {
			var b [8]byte
			b[0] = 0x80 | byte(len(s))
			copy(b[1:], s)
			return binary.BigEndian.Uint64(b[:])
		}
		off := uint64(len(buf))
		buf = binary.BigEndian.AppendUint16(buf, aslTypeString)
		buf = binary.BigEndian.AppendUint32(buf, uint32(len(s)+1))
		buf = append(buf, s...)
		buf = append(buf, 0)
		return off
	}

	var offsets []int
	prevNextField := -1
	for _, r := range records {
		host := strRef("Mac-Fixture")
		sender := strRef("powerd")
		facility := strRef("com.apple.iokit.power")
		message := strRef(r.message)
		var pairs []uint64
		for _, p := range r.kv {
			pairs = append(pairs, strRef(p.key))
			if p.value == nil {
				pairs = append(pairs, 0)
			} else {
				pairs = append(pairs, strRef(*p.value))
			}
		}

		off := len(buf)
		offsets = append(offsets, off)
		if prevNextField < 0 {
			binary.BigEndian.PutUint64(buf[16:], uint64(off))
		} else {
			binary.BigEndian.PutUint64(buf[prevNextField:], uint64(off))
		}
		binary.BigEndian.PutUint64(buf[37:], uint64(off))

		body := make([]byte, 0, aslMsgFixedLen+8*len(pairs))
		body = binary.BigEndian.AppendUint64(body, 0)                    // next
		body = binary.BigEndian.AppendUint64(body, uint64(len(offsets))) // message ID
		body = binary.BigEndian.AppendUint64(body, uint64(r.time))
		body = binary.BigEndian.AppendUint32(body, 0)          // nanoseconds
		body = binary.BigEndian.AppendUint16(body, 5)          // level
		body = binary.BigEndian.AppendUint16(body, 0)          // flags
		body = binary.BigEndian.AppendUint32(body, 555)        // pid
		body = binary.BigEndian.AppendUint32(body, 0)          // uid
		body = binary.BigEndian.AppendUint32(body, 0)          // gid
		body = binary.BigEndian.AppendUint32(body, ^uint32(0)) // read uid
		body = binary.BigEndian.AppendUint32(body, 80)         // read gid
		body = binary.BigEndian.AppendUint32(body, 0)          // ref pid
		body = binary.BigEndian.AppendUint32(body, uint32(len(pairs)))
		for _, ref := range []uint64{host, sender, facility, message, 0, 0} {
			body = binary.BigEndian.AppendUint64(body, ref)
		}
		for _, ref := range pairs {
			body = binary.BigEndian.AppendUint64(body, ref)
		}
		body = binary.BigEndian.AppendUint64(body, 0) // previous

		buf = binary.BigEndian.AppendUint16(buf, aslTypeMessage)
		buf = binary.BigEndian.AppendUint32(buf, uint32(len(body)))
		prevNextField = len(buf)
		buf = append(buf, body...)
	}
	return buf, offsets
}

// fixtureRecords are synthetic powerd messages in the shapes powerd writes for its own events (PowerManagement's pmconfigd/PrivateLib.m) and assertion changes.
func fixtureRecords(base int64) []fixtureRecord {
	return []fixtureRecord{
		{time: base, message: "powerd process is started\n", kv: []fixtureKV{kv("com.apple.iokit.domain", "Start")}},
		{time: base + 60, message: "Entering Sleep state due to 'Clamshell Sleep':TCPKeepAlive=active", kv: []fixtureKV{
			kv("com.apple.iokit.domain", "Sleep"),
			kv("batterypercentage", "76"),
			kv("powersource", "Batt"),
			kv("signature", "success"),
			kv("uuid", "8F0E2C1A-5B7D-4E6F-9A0B-1C2D3E4F5A6B"),
			kv("tcpkeepaliveplatform", "active"),
		}},
		{time: base + 3600, message: "DarkWake from Deep Idle [CDNP] : due to SMC.OutboxNotEmpty/\n", kv: []fixtureKV{
			kv("com.apple.iokit.domain", "DarkWake"),
			kv("value", "1"),
			kv("uuid", "8F0E2C1A-5B7D-4E6F-9A0B-1C2D3E4F5A6B"),
		}},
		{time: base + 7200, message: "Wake from Deep Idle [CDNPB] : due to EC.LidOpen/Lid Open\n", kv: []fixtureKV{
			kv("com.apple.iokit.domain", "Wake"),
			kv("powersource", "BATT"),
			kv("claimedEvents-0", "DriverReason:Lid Open - DriverDetails:"),
			{key: "OSActivityID"},
		}},
		{time: base + 7205, message: "[System: DeclUser kDisp]", kv: []fixtureKV{
			kv("com.apple.iokit.domain", "Assertions"),
			kv("Action", "Created"),
			kv("AssertType", "UserIsActive"),
			kv("AssertName", "com.apple.powerd.ws.initialize"),
			kv("ProcessName", "powerd"),
			kv("Process", "555"),
			kv("AssertId", "0x100008000"),
			kv("AssertAge", "00:00:00 "),
		}},
		{time: base + 7300, message: "Display is turned on", kv: []fixtureKV{kv("com.apple.iokit.domain", "Notification")}},
	}
}

func TestParseASL(t *testing.T) {
	data, _ := buildASL(fixtureRecords(1796600000))
	records, err := parseASL(data)
	require.NoError(t, err)
	require.Len(t, records, 6)

	assert.Equal(t, int64(1796600000), records[0].time)
	assert.Equal(t, "powerd process is started\n", records[0].message)
	assert.Equal(t, []aslKV{{"com.apple.iokit.domain", "Start"}}, records[0].kv)

	assert.Equal(t, int64(1796600060), records[1].time)
	assert.Equal(t, "Entering Sleep state due to 'Clamshell Sleep':TCPKeepAlive=active", records[1].message)
	assert.Equal(t, aslKV{"uuid", "8F0E2C1A-5B7D-4E6F-9A0B-1C2D3E4F5A6B"}, records[1].kv[4])

	// A key written without a value reads back with an empty value.
	assert.Equal(t, aslKV{"OSActivityID", ""}, records[3].kv[3])
	assert.Equal(t, "[System: DeclUser kDisp]", records[4].message)
}

func TestParseASLEmptyStore(t *testing.T) {
	data, _ := buildASL(nil)
	records, err := parseASL(data)
	assert.NoError(t, err)
	assert.Empty(t, records)
}

func TestParseASLRejectsOtherFiles(t *testing.T) {
	_, err := parseASL([]byte("not an asl file"))
	assert.Error(t, err)

	data, _ := buildASL(fixtureRecords(1796600000))
	data[0] = 'X'
	_, err = parseASL(data)
	assert.Error(t, err)

	data, _ = buildASL(fixtureRecords(1796600000))
	binary.BigEndian.PutUint32(data[12:], 1)
	_, err = parseASL(data)
	assert.ErrorContains(t, err, "version 1")
}

func TestParseASLTruncated(t *testing.T) {
	data, offsets := buildASL(fixtureRecords(1796600000))
	// Every cut short of the end returns the messages whose records end before the cut, and an error.
	for cut := 0; cut < len(data); cut++ {
		complete := 0
		for _, off := range offsets {
			if off+6+int(binary.BigEndian.Uint32(data[off+2:])) <= cut {
				complete++
			}
		}
		records, err := parseASL(data[:cut])
		assert.Error(t, err, "cut at %d", cut)
		assert.Len(t, records, complete, "cut at %d", cut)
	}
}

func TestParseASLTruncatedInsideRecord(t *testing.T) {
	data, offsets := buildASL(fixtureRecords(1796600000))
	records, err := parseASL(data[:offsets[3]+40])
	assert.Error(t, err)
	assert.Len(t, records, 3)
	assert.Equal(t, int64(1796600000+3600), records[2].time)
}

func TestParseASLCorrupt(t *testing.T) {
	put64 := func(data []byte, off int, v uint64) { binary.BigEndian.PutUint64(data[off:], v) }

	t.Run("next pointing backwards stops the walk", func(t *testing.T) {
		data, offsets := buildASL(fixtureRecords(1796600000))
		put64(data, offsets[1]+6, uint64(offsets[0]))
		records, err := parseASL(data)
		assert.Error(t, err)
		assert.Len(t, records, 2)
	})

	t.Run("next pointing at itself stops the walk", func(t *testing.T) {
		data, offsets := buildASL(fixtureRecords(1796600000))
		put64(data, offsets[2]+6, uint64(offsets[2]))
		records, err := parseASL(data)
		assert.Error(t, err)
		assert.Len(t, records, 3)
	})

	t.Run("next past the end of the file", func(t *testing.T) {
		data, offsets := buildASL(fixtureRecords(1796600000))
		put64(data, offsets[0]+6, 1<<62)
		records, err := parseASL(data)
		assert.Error(t, err)
		assert.Len(t, records, 1)
	})

	t.Run("first pointing at a string record", func(t *testing.T) {
		data, _ := buildASL(fixtureRecords(1796600000))
		put64(data, 16, aslHeaderLen)
		records, err := parseASL(data)
		assert.Error(t, err)
		assert.Empty(t, records)
	})

	t.Run("message reference past the end of the file", func(t *testing.T) {
		data, offsets := buildASL(fixtureRecords(1796600000))
		put64(data, offsets[1]+6+60+24, ^uint64(0)>>1)
		records, err := parseASL(data)
		assert.Error(t, err)
		assert.Len(t, records, 1)
	})

	t.Run("inline string longer than seven bytes", func(t *testing.T) {
		data, offsets := buildASL(fixtureRecords(1796600000))
		put64(data, offsets[1]+6+60+24, 0x8f00000000000000)
		records, err := parseASL(data)
		assert.Error(t, err)
		assert.Len(t, records, 1)
	})

	t.Run("key value count larger than the record", func(t *testing.T) {
		data, offsets := buildASL(fixtureRecords(1796600000))
		binary.BigEndian.PutUint32(data[offsets[2]+6+56:], 1<<31)
		records, err := parseASL(data)
		assert.Error(t, err)
		assert.Len(t, records, 2)
	})

	t.Run("record length larger than the file", func(t *testing.T) {
		data, offsets := buildASL(fixtureRecords(1796600000))
		binary.BigEndian.PutUint32(data[offsets[4]+2:], ^uint32(0))
		records, err := parseASL(data)
		assert.Error(t, err)
		assert.Len(t, records, 4)
	})

	t.Run("next pointing inside the message", func(t *testing.T) {
		data, offsets := buildASL(fixtureRecords(1796600000))
		put64(data, offsets[0]+6, uint64(offsets[0]+8))
		records, err := parseASL(data)
		assert.Error(t, err)
		assert.Len(t, records, 1)
	})

	t.Run("key with no string", func(t *testing.T) {
		data, offsets := buildASL(fixtureRecords(1796600000))
		put64(data, offsets[1]+6+108, 0)
		records, err := parseASL(data)
		assert.Error(t, err)
		assert.Len(t, records, 1)
	})

	t.Run("string without its terminating NUL", func(t *testing.T) {
		data, offsets := buildASL(fixtureRecords(1796600000))
		// The last string record before message 1 is its longest key or value; drop its NUL.
		data[offsets[1]-1] = 'x'
		records, err := parseASL(data)
		assert.Error(t, err)
		assert.Len(t, records, 1)
	})
}

func FuzzParseASL(f *testing.F) {
	data, offsets := buildASL(fixtureRecords(1796600000))
	f.Add(data)
	f.Add(data[:offsets[2]+50])
	empty, _ := buildASL(nil)
	f.Add(empty)
	f.Fuzz(func(t *testing.T, data []byte) {
		records, _ := parseASL(data)
		// Every message record is at least aslMsgFixedLen bytes after its 6 byte record header, so a file cannot hold more messages than that allows.
		assert.LessOrEqual(t, len(records), len(data)/(aslMsgFixedLen+6)+1)
	})
}
