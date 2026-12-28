-- DNSQL. The complete UDP DNS protocol engine is one SELECT.
-- Input: :packet (raw UDP payload BLOB). Output: zero or one raw reply as hex.
WITH RECURSIVE
input AS (
    SELECT hex(:packet) AS h, length(:packet) AS n
),
indices(i) AS (
    SELECT 0 FROM input WHERE n BETWEEN 12 AND 4096
    UNION ALL
    SELECT i + 1 FROM indices, input WHERE i + 1 < n
),
octets AS MATERIALIZED (
    SELECT i,
           16 * (instr('0123456789ABCDEF', substr(h, 2*i+1, 1))-1)
              + (instr('0123456789ABCDEF', substr(h, 2*i+2, 1))-1) AS b
    FROM indices, input
),
header AS MATERIALIZED (
    SELECT h, n,
           substr(h, 1, 4) AS id,
           (SELECT b FROM octets WHERE i=2) AS flags_hi,
           (SELECT b FROM octets WHERE i=3) AS flags_lo,
           256*(SELECT b FROM octets WHERE i=4)+(SELECT b FROM octets WHERE i=5) AS qd,
           256*(SELECT b FROM octets WHERE i=6)+(SELECT b FROM octets WHERE i=7) AS an,
           256*(SELECT b FROM octets WHERE i=8)+(SELECT b FROM octets WHERE i=9) AS ns,
           256*(SELECT b FROM octets WHERE i=10)+(SELECT b FROM octets WHERE i=11) AS ar
    FROM input
    WHERE n BETWEEN 12 AND 4096
),
-- Walk the first, uncompressed QNAME; never follow untrusted pointers.
-- Each pos is a label boundary. A terminal row points just past the root.
labels(pos, done) AS (
    SELECT 12, 0
    FROM header WHERE qd=1 AND (flags_hi & 128)=0
    UNION ALL
    SELECT pos+1+b, b=0
    FROM labels JOIN octets ON i=pos
    WHERE NOT done AND b BETWEEN 0 AND 63 AND pos+1+b-12<=255
      AND pos+1+b<=(SELECT n FROM input)
),
question AS MATERIALIZED (
    SELECT pos AS endname, pos+4 AS qend,
           substr(h, 25, 2*(pos+4-12)) AS original,
           (SELECT group_concat(v,'') FROM (
                SELECT printf('%02X', CASE WHEN b BETWEEN 65 AND 90 THEN b+32 ELSE b END) AS v
                FROM octets WHERE i>=12 AND i<pos ORDER BY i
           )) AS canonical,
           256*(SELECT b FROM octets WHERE i=pos)+(SELECT b FROM octets WHERE i=pos+1) AS qtype,
           256*(SELECT b FROM octets WHERE i=pos+2)+(SELECT b FROM octets WHERE i=pos+3) AS qclass
    FROM labels, header
    WHERE done AND pos+4<=n
),
-- Accept an ordinary query, optionally carrying one well-framed EDNS OPT.
-- We do not negotiate EDNS; replies retain the classic 512-byte limit.
shape AS MATERIALIZED (
    SELECT header.*, question.*,
           CASE
               WHEN qd!=1 OR an!=0 OR ns!=0 OR qend IS NULL THEN 0
               WHEN ar=0 AND qend=n THEN 1
               WHEN ar=1 AND qend+11<=n
                    AND substr(h, 2*qend+1, 6)='000029'
                    AND qend+11+256*(SELECT b FROM octets WHERE i=qend+9)
                               +(SELECT b FROM octets WHERE i=qend+10)=n THEN 1
               ELSE 0
           END AS valid
    FROM header LEFT JOIN question ON 1
    WHERE (flags_hi & 128)=0
),
-- Longest matching configured zone, at a genuine label boundary.
zone_match AS MATERIALIZED (
    SELECT hex(zones.name) AS zone
    FROM zones, question
    WHERE EXISTS (
        SELECT 1 FROM labels
        WHERE NOT done AND substr(canonical, 2*(pos-12)+1)=hex(zones.name)
    )
    ORDER BY length(zones.name) DESC LIMIT 1
),
decision AS MATERIALIZED (
    SELECT shape.*, (SELECT zone FROM zone_match) AS zone,
           CASE
               WHEN NOT valid THEN 1                              -- FORMERR
               WHEN (flags_hi & 120)!=0 THEN 4                     -- NOTIMP
               WHEN qclass!=1 OR qtype IN (251,252) OR
                    NOT EXISTS (SELECT 1 FROM zone_match) THEN 5   -- REFUSED
               WHEN NOT EXISTS (
                    SELECT 1 FROM names, zone_match
                    WHERE hex(names.name)=canonical AND hex(names.zone)=zone_match.zone
               ) THEN 3                                          -- NXDOMAIN
               ELSE 0                                            -- NOERROR (possibly NODATA)
           END AS rcode
    FROM shape
),
answers AS (
    SELECT type, rdata,
           'C00C' || printf('%04X0001%08X%04X',type,ttl,length(rdata)) || hex(rdata) AS wire
    FROM records, decision
    WHERE rcode=0 AND hex(owner)=canonical AND (type=qtype OR qtype=255)
),
answer_set AS MATERIALIZED (
    SELECT count(*) AS count, coalesce(group_concat(wire,''),'') AS wire
    FROM (SELECT wire FROM answers ORDER BY type,rdata)
),
authority AS (
    -- Negative authoritative answers carry the zone SOA.
    SELECT hex(owner) ||
           printf('%04X0001%08X%04X',type,ttl,length(rdata)) || hex(rdata) AS wire
    FROM records, decision, answer_set
    WHERE (rcode=3 OR (rcode=0 AND count=0))
      AND hex(owner)=zone AND type=6
),
authority_set AS MATERIALIZED (
    SELECT count(*) AS count, coalesce(group_concat(wire,''),'') AS wire FROM authority
),
response AS (
    SELECT id, flags_hi, rcode, zone, valid,
           CASE WHEN valid THEN original ELSE '' END AS question_wire,
           answer_set.count AS ac, answer_set.wire AS aw,
           authority_set.count AS nc, authority_set.wire AS nw,
           CASE WHEN 12+length(CASE WHEN valid THEN original ELSE '' END
                  || answer_set.wire || authority_set.wire)/2>512 THEN 1 ELSE 0 END AS truncated
    FROM decision, answer_set, authority_set
)
SELECT id ||
       printf('%04X%04X%04X%04X0000',
           32768 | ((flags_hi & 121)<<8)
                 | (CASE WHEN rcode IN (0,3) AND zone IS NOT NULL THEN 1024 ELSE 0 END)
                 | (truncated<<9) | rcode,
           valid,
           CASE WHEN truncated THEN 0 ELSE ac END,
           CASE WHEN truncated THEN 0 ELSE nc END)
       || question_wire
       || CASE WHEN truncated THEN '' ELSE aw || nw END AS reply
FROM response;
