use evtx::EvtxParser;

fn main() {
    let path = std::env::args().skip(1).collect::<Vec<_>>().join(" ");
    let mut parser = EvtxParser::from_path(&path).expect("not a valid evtx file");

    for record in parser.records_json_value().take(1) {
        match record {
            Ok(r) => {
                println!("time={} id={}", r.timestamp, r.event_record_id);
                println!("{}", serde_json::to_string_pretty(&r.data).unwrap());
            }
            Err(e) => eprintln!("bad record: {e}"),
        }
    }
}
