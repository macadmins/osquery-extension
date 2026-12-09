package powerdhistory

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
)

/*
The ASL store file format, as asl_file.h and asl_file.c in Apple's open source syslog project describe it. All integers are big-endian.

The file starts with an 80 byte header: the cookie "ASL DB" padded to 12 bytes, a 4 byte version, the 8 byte offset of the first message record, an 8 byte creation time, a 4 byte string cache size, a 1 byte filter mask at offset 36, the 8 byte offset of the last message record at offset 37, and zero padding. (The diagram in asl_file.h lists the last offset before the mask; its DB_HEADER_FILTER_MASK_OFFSET and DB_HEADER_LAST_OFFSET give this order.)

Every record after the header starts with a 2 byte type (0 for a message, 1 for a string) and a 4 byte length of the data that follows. A string record's data is the string and its terminating NUL. A message record's data is, in order: next message offset (8), message ID (8), time in seconds (8), nanoseconds (4), level (2), flags (2), pid, uid, gid, read uid, read gid and ref pid (4 each), the number of key and value references (4), references to the host, sender, facility, message, ref proc and session strings (8 each), the key and value references (8 each), and the previous message offset (8).

A string reference is 0 for no string, an inline string when the top bit of its first byte is set (the low four bits of that byte are the length, at most 7, and the next bytes are the string), and otherwise the offset of a string record.
*/
const (
	aslHeaderLen   = 80
	aslCookie      = "ASL DB"
	aslVersion     = 2
	aslTypeMessage = 0
	aslTypeString  = 1
	// aslMsgFixedLen is the size of a message record's data with no key and value references.
	aslMsgFixedLen = 116
	// aslRecordHeaderLen is the type and length that start every record.
	aslRecordHeaderLen = 6
)

// aslKV is one key and value of a message, in the order the file stores them.
type aslKV struct {
	key   string
	value string
}

// aslRecord is the part of an ASL message that macos_powerd_history reports.
type aslRecord struct {
	time    int64
	message string
	kv      []aslKV
}

// parseASL reads the messages of a version 2 ASL store file. It follows the chain of next offsets from the header's first message, as asl_file_fetch_next does, and stops at the first record that does not decode: a file still being written or cut short returns the messages before the damage along with an error. Every offset is bounds checked against data and each message must start after the previous one ends, so damaged input cannot loop, read out of range or make the walk revisit bytes.
func parseASL(data []byte) ([]aslRecord, error) {
	if len(data) < aslHeaderLen || !bytes.HasPrefix(data, []byte(aslCookie)) {
		return nil, errors.New("not an ASL store file")
	}
	if v := binary.BigEndian.Uint32(data[12:]); v != aslVersion {
		return nil, fmt.Errorf("unsupported ASL store version %d", v)
	}

	p := aslParser{data: data, strings: make(map[uint64]string)}
	var records []aslRecord
	for off := binary.BigEndian.Uint64(data[16:]); off != 0; {
		record, next, end, err := p.message(off)
		if err != nil {
			return records, fmt.Errorf("message at offset %d: %w", off, err)
		}
		records = append(records, record)
		if next != 0 && next < end {
			return records, fmt.Errorf("message at offset %d: next message offset %d is not after it", off, next)
		}
		off = next
	}
	return records, nil
}

type aslParser struct {
	data []byte
	// strings caches string records by offset, since a file repeats the same keys and values in every message.
	strings map[uint64]string
}

// record returns the data of the record of type typ at off.
func (p *aslParser) record(off uint64, typ uint16) ([]byte, error) {
	size := uint64(len(p.data))
	if off > size || size-off < aslRecordHeaderLen {
		return nil, errors.New("record header past the end of the file")
	}
	if got := binary.BigEndian.Uint16(p.data[off:]); got != typ {
		return nil, fmt.Errorf("record type %d, want %d", got, typ)
	}
	n := uint64(binary.BigEndian.Uint32(p.data[off+2:]))
	start := off + aslRecordHeaderLen
	if n > size-start {
		return nil, errors.New("record data past the end of the file")
	}
	return p.data[start : start+n], nil
}

// string resolves a string reference.
func (p *aslParser) string(ref uint64) (string, error) {
	if ref == 0 {
		return "", nil
	}
	if top := byte(ref >> 56); top&0x80 != 0 {
		n := int(top & 0x0f)
		if n > 7 {
			return "", fmt.Errorf("inline string length %d", n)
		}
		var b [8]byte
		binary.BigEndian.PutUint64(b[:], ref)
		return string(b[1 : 1+n]), nil
	}
	if s, ok := p.strings[ref]; ok {
		return s, nil
	}
	b, err := p.record(ref, aslTypeString)
	if err != nil {
		return "", fmt.Errorf("string at offset %d: %w", ref, err)
	}
	// asl_file.c requires exactly one NUL, at the end.
	if len(b) == 0 || bytes.IndexByte(b, 0) != len(b)-1 {
		return "", fmt.Errorf("string at offset %d is not NUL terminated", ref)
	}
	s := string(b[:len(b)-1])
	p.strings[ref] = s
	return s, nil
}

// message decodes the message record at off and returns it with the offset of the next message and the offset just past this record. A writer appends records, so the next message starts after this one ends.
func (p *aslParser) message(off uint64) (aslRecord, uint64, uint64, error) {
	b, err := p.record(off, aslTypeMessage)
	if err != nil {
		return aslRecord{}, 0, 0, err
	}
	end := off + aslRecordHeaderLen + uint64(len(b))
	if len(b) < aslMsgFixedLen {
		return aslRecord{}, 0, 0, fmt.Errorf("message record of %d bytes", len(b))
	}
	refs := uint64(binary.BigEndian.Uint32(b[56:]))
	if refs > uint64(len(b)-aslMsgFixedLen)/8 {
		return aslRecord{}, 0, 0, fmt.Errorf("%d key and value references do not fit the record", refs)
	}

	record := aslRecord{time: int64(binary.BigEndian.Uint64(b[16:]))}
	// Host, sender, facility, message, ref proc and session. Only the message is reported, but like asl_file.c a record whose strings do not resolve is treated as damaged.
	for i := 0; i < 6; i++ {
		s, err := p.string(binary.BigEndian.Uint64(b[60+8*i:]))
		if err != nil {
			return aslRecord{}, 0, 0, err
		}
		if i == 3 {
			record.message = s
		}
	}
	// An odd count leaves a key with no value; like asl_file.c, which reads count/2 pairs, the extra reference is ignored.
	for i := uint64(0); i+1 < refs; i += 2 {
		keyRef := binary.BigEndian.Uint64(b[108+8*i:])
		if keyRef == 0 {
			return aslRecord{}, 0, 0, errors.New("key with no string")
		}
		key, err := p.string(keyRef)
		if err != nil {
			return aslRecord{}, 0, 0, err
		}
		value, err := p.string(binary.BigEndian.Uint64(b[108+8*(i+1):]))
		if err != nil {
			return aslRecord{}, 0, 0, err
		}
		record.kv = append(record.kv, aslKV{key: key, value: value})
	}
	return record, binary.BigEndian.Uint64(b[0:]), end, nil
}
