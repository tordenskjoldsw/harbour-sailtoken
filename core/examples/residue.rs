//! Looks for keys and TOTP secrets in the memory of a process that locked
//! its file (`cargo run --release --example residue`). The process calls
//! the C API the way the app's bridge does, with the slow calls on a worker
//! thread; its parent knows the secrets and searches its memory. A model of
//! the app, not the app. Fake data only.

use std::collections::HashSet;
use std::fs::File;
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::process::{Command, Stdio};
use std::ptr::null_mut;
use std::sync::mpsc::{channel, Sender};

use sailtoken_core::accounts;
use sailtoken_core::ffi::accounts::{
    st_account_add, st_account_code, st_account_list, st_account_list_free, st_account_list_length,
    st_account_list_uuid,
};
use sailtoken_core::ffi::database::{
    st_database_create, st_database_free, st_database_merge, st_database_open,
    st_database_open_like, st_database_save,
};
use sailtoken_core::ffi::import::{
    st_import_add, st_import_duplicates, st_import_free, st_import_from_file, st_import_new,
};
use sailtoken_core::ffi::pending::{
    st_pending_code, st_pending_free, st_pending_from_secret, st_pending_from_uri,
};
use sailtoken_core::ffi::{
    st_bytes_free, st_string_free, StBytes, StDatabase, StMergeChanges, StString,
    ST_ALGORITHM_SHA1, ST_ENCODER_DECIMAL, ST_KDF_STANDARD, ST_OK, ST_UUID_LENGTH,
};
use sailtoken_core::kdbx::{CompositeKey, Database, KdfLevel, OuterHeader};
use sailtoken_core::otp::{Algorithm, Encoder, TotpSettings};
use sha2::{Digest, Sha256, Sha512};
use zeroize::Zeroizing;

const PASSWORD: &[u8] = b"sailvault-fixture";
const AES_KDF_FILE: &[u8] = include_bytes!("../tests/fixtures/kdbx4-aes-aeskdf.kdbx");
const NOW: i64 = 1_790_000_000;
/// Made up, in Base32: 20, 32 and 64 bytes, as services give out for the
/// three algorithms.
const STORED: [(Algorithm, &str); 3] = [
    (Algorithm::Sha1, "MRSXG5DJNZTSA5DIMUQHGZLFMQQGC43U"),
    (
        Algorithm::Sha256,
        "NFXHI2LSNRUWWZJAORUGKIDTMVRW63TEEBXW4ZJAN5TCAMZSEAXC",
    ),
    (
        Algorithm::Sha512,
        "ORUGKIDMN5XGOZLTOQQG63TFFQQHG2LYOR4S2ZTPOVZCAYTZORSXGIDPMYQG2YLEMUQHK4BAONSWGZLUMFRGGZDFMZTWQ2LKNNWG23TP",
    ),
];
/// The one that is added while the file is open.
const ADDED: &str = "OBWGKYLTMUQGI3ZANZXXIIDMMVQWWIDN";
/// What the process does before its memory is searched.
const SCENARIOS: [&str; 7] = [
    "unlock",
    "codes",
    "add-secret",
    "add-uri",
    "import",
    "sync",
    "create",
];
const PAGE: usize = 4096;
/// Shorter pieces could be there by chance.
const PIECE: usize = 16;

fn main() {
    let arguments: Vec<String> = std::env::args().collect();
    match arguments.get(1).map(String::as_str) {
        // SAFETY: the calls follow the contract in `sailtoken_core.h`.
        Some("--locked-process") => unsafe { locked_process(&arguments[2], &arguments[3]) },
        _ => std::process::exit(i32::from(search_all())),
    }
}

struct Handle<T>(*mut T);
// SAFETY: one thread at a time uses the handle, as in the app.
unsafe impl<T> Send for Handle<T> {}
impl<T> Handle<T> {
    fn get(&self) -> *mut T {
        self.0
    }
}

type Job = Box<dyn FnOnce() + Send>;

/// Something on the worker's stack that the search must find, or it does
/// not reach the stacks. Computed, so that only the stack holds it.
fn marker() -> [u8; 32] {
    std::array::from_fn(|index| (index * 37 + 11) as u8 ^ 0x5a)
}

/// A thread that stays alive with its stack, like a pool thread of the app.
struct Worker(Sender<Job>);

impl Worker {
    fn start() -> Self {
        let (sender, jobs) = channel::<Job>();
        std::thread::spawn(move || {
            let marker = marker();
            for job in jobs {
                job();
                std::hint::black_box(&marker);
            }
        });
        Self(sender)
    }

    fn run<T: 'static>(&self, call: impl FnOnce() -> *mut T + Send + 'static) -> *mut T {
        let (sender, result) = channel();
        let job = move || sender.send(Handle(call())).expect("main thread");
        self.0.send(Box::new(job)).expect("worker");
        result.recv().expect("worker").get()
    }
}

unsafe fn open(worker: &Worker, file: Vec<u8>, password: Zeroizing<Vec<u8>>) -> *mut StDatabase {
    worker.run(move || {
        let mut database = null_mut();
        // SAFETY: the slices and the output live through the call.
        let status = unsafe {
            st_database_open(
                file.as_ptr(),
                file.len(),
                password.as_ptr(),
                password.len(),
                true,
                std::ptr::null(),
                0,
                &mut database,
            )
        };
        assert_eq!(status, ST_OK);
        database
    })
}

unsafe fn create(worker: &Worker, password: Zeroizing<Vec<u8>>) -> *mut StDatabase {
    worker.run(move || {
        let (mut database, name) = (null_mut(), b"Created");
        let mut file = StBytes::EMPTY;
        // SAFETY: as above; the file is released once.
        unsafe {
            let status = st_database_create(
                password.as_ptr(),
                password.len(),
                name.as_ptr(),
                name.len(),
                ST_KDF_STANDARD,
                NOW,
                &mut database,
                &mut file,
            );
            assert_eq!(status, ST_OK);
            st_bytes_free(file);
        }
        database
    })
}

unsafe fn save(worker: &Worker, database: *mut StDatabase, path: String) {
    let handle = Handle(database);
    worker.run(move || {
        let mut file = StBytes::EMPTY;
        // SAFETY: nothing else uses the handle meanwhile.
        unsafe {
            assert_eq!(st_database_save(handle.get(), &mut file), ST_OK);
            std::fs::write(
                saved_path(&path),
                std::slice::from_raw_parts(file.data, file.length),
            )
            .expect("file");
            st_bytes_free(file);
        }
        handle.get()
    });
}

fn saved_path(path: &str) -> String {
    format!("{path}.saved")
}

/// Shows the code of every account, as the list does each second.
unsafe fn show_codes(database: *mut StDatabase) {
    let mut list = null_mut();
    // SAFETY: the handles are live and released once.
    unsafe {
        assert_eq!(st_account_list(database, &mut list), ST_OK);
        for index in 0..st_account_list_length(list) {
            let mut uuid = [0; ST_UUID_LENGTH];
            st_account_list_uuid(list, index, uuid.as_mut_ptr());
            let (mut code, mut remaining) = (StString::EMPTY, 0);
            st_account_code(database, uuid.as_ptr(), NOW, &mut code, &mut remaining);
            st_string_free(code);
        }
        st_account_list_free(list);
    }
}

/// Adds an account as the confirmation page does, after showing its code.
unsafe fn add(database: *mut StDatabase, typed: bool, text: &[u8]) {
    let mut pending = null_mut();
    // SAFETY: as above.
    unsafe {
        let status = if typed {
            st_pending_from_secret(
                text.as_ptr(),
                text.len(),
                ST_ALGORITHM_SHA1,
                6,
                30,
                ST_ENCODER_DECIMAL,
                &mut pending,
            )
        } else {
            st_pending_from_uri(text.as_ptr(), text.len(), &mut pending)
        };
        assert_eq!(status, ST_OK);
        let (mut code, mut remaining) = (StString::EMPTY, 0);
        st_pending_code(pending, NOW, &mut code, &mut remaining);
        st_string_free(code);
        let (issuer, name, mut uuid) = (b"Example", b"added", [0; ST_UUID_LENGTH]);
        let status = st_account_add(
            database,
            pending,
            issuer.as_ptr(),
            issuer.len(),
            name.as_ptr(),
            name.len(),
            NOW,
            uuid.as_mut_ptr(),
        );
        assert_eq!(status, ST_OK);
        st_pending_free(pending);
    }
}

/// Reads an export file on the worker and adds its account.
unsafe fn import(worker: &Worker, database: *mut StDatabase, file: Zeroizing<Vec<u8>>) {
    let import = worker.run(move || {
        let import = st_import_new();
        // SAFETY: the handle and the slice live through the call.
        let status =
            unsafe { st_import_from_file(import, file.as_ptr(), file.len(), std::ptr::null(), 0) };
        assert_eq!(status, ST_OK);
        import
    });
    let (mut known, mut added) = (0, 0);
    // SAFETY: two live handles; the import is freed once.
    unsafe {
        assert_eq!(st_import_duplicates(database, import, &mut known, 1), ST_OK);
        assert_eq!(
            st_import_add(database, import, &1, 1, NOW, &mut added),
            ST_OK
        );
        st_import_free(import);
    }
    assert_eq!((known, added), (0, 1));
}

unsafe fn sync(worker: &Worker, database: *mut StDatabase, file: Vec<u8>) {
    let like = Handle(database);
    let copy = worker.run(move || {
        let mut copy = null_mut();
        // SAFETY: nothing changes the handle meanwhile.
        let status =
            unsafe { st_database_open_like(like.get(), file.as_ptr(), file.len(), &mut copy) };
        assert_eq!(status, ST_OK);
        copy
    });
    let mut changes = StMergeChanges::default();
    // SAFETY: two live handles.
    unsafe {
        assert_eq!(st_database_merge(database, copy, &mut changes), ST_OK);
        st_database_free(copy);
    }
}

/// Unbuffered, so no copy stays behind that the app would not have.
fn receive(length: usize) -> Zeroizing<Vec<u8>> {
    let mut secret = Zeroizing::new(vec![0; length]);
    File::open("/dev/stdin")
        .and_then(|mut input| input.read_exact(&mut secret))
        .expect("parent");
    secret
}

unsafe fn locked_process(path: &str, scenario: &str) {
    let password = receive(PASSWORD.len());
    let length = receive(2);
    let added = receive(usize::from(u16::from_le_bytes([length[0], length[1]])));
    let file = std::fs::read(path).expect("file");
    let worker = Worker::start();
    // SAFETY: the handle is used by one thread at a time and freed once.
    unsafe {
        let database = if scenario == "create" {
            create(&worker, password)
        } else {
            open(&worker, file.clone(), password)
        };
        match scenario {
            "codes" => show_codes(database),
            "add-secret" | "add-uri" => {
                add(database, scenario == "add-secret", &added);
                show_codes(database);
                save(&worker, database, path.to_owned());
            }
            "import" => {
                import(&worker, database, added.clone());
                save(&worker, database, path.to_owned());
            }
            "sync" => {
                sync(&worker, database, file);
                save(&worker, database, path.to_owned());
            }
            _ => {}
        }
        st_database_free(database);
    }
    drop(added);
    println!("locked");
    std::io::stdin()
        .read_line(&mut String::new())
        .expect("parent");
}

/// What the user scans, types or picks in a scenario.
fn added_text(scenario: &str) -> String {
    match scenario {
        "add-uri" => format!("otpauth://totp/Example:added?secret={ADDED}&issuer=Example"),
        "import" => format!(
            r#"{{"version":1,"header":{{"slots":null,"params":null}},"db":{{"version":3,"entries":[
            {{"type":"totp","name":"added","issuer":"Example",
            "info":{{"secret":"{ADDED}","algo":"SHA1","digits":6,"period":30}}}}]}}}}"#
        ),
        _ => ADDED.to_owned(),
    }
}

type Secrets = Vec<(String, Vec<u8>)>;

/// The master seed, field 4 of the outer header.
fn master_seed(file: &[u8]) -> &[u8] {
    let mut fields = &file[12..];
    loop {
        let length = u32::from_le_bytes(fields[1..5].try_into().expect("length")) as usize;
        if fields[0] == 4 {
            return &fields[5..5 + length];
        }
        fields = &fields[5 + length..];
    }
}

fn key() -> CompositeKey {
    CompositeKey::new(Some(PASSWORD), None).expect("key")
}

/// The keys of one file, which every save draws anew.
fn file_secrets(file: &[u8]) -> Secrets {
    let (header, _) = OuterHeader::parse(file).expect("header");
    let transformed = header.kdf.transform(&key()).expect("transformed key");
    let seeded = [master_seed(file), &transformed[..]].concat();
    vec![
        ("transformed key".into(), transformed.to_vec()),
        ("cipher key".into(), Sha256::digest(&seeded).to_vec()),
        (
            "HMAC key".into(),
            Sha512::digest([&seeded[..], &[1]].concat()).to_vec(),
        ),
    ]
}

/// Base32 without padding, apart from bits that fill no byte.
fn base32(text: &str) -> Vec<u8> {
    let (mut bytes, mut bits, mut length) = (Vec::new(), 0u32, 0);
    for character in text.bytes() {
        let value = match character {
            b'A'..=b'Z' => character - b'A',
            _ => character - b'2' + 26,
        };
        bits = bits << 5 | u32::from(value);
        length += 5;
        if length >= 8 {
            length -= 8;
            bytes.push((bits >> length) as u8);
        }
    }
    bytes
}

/// A TOTP secret as text, as bytes and as HMAC pads it.
fn totp_secrets(name: &str, text: &str) -> Secrets {
    let seed = base32(text);
    let padded = |pad: u8| seed.iter().map(|byte| byte ^ pad).collect::<Vec<u8>>();
    vec![
        (format!("{name}, text"), text.as_bytes().to_vec()),
        (format!("{name}, bytes"), seed.clone()),
        (format!("{name}, inner pad"), padded(0x36)),
        (format!("{name}, outer pad"), padded(0x5c)),
    ]
}

/// Every writable mapping of the process, apart from pages that cannot be
/// read, such as the guard page of a stack, which may share its mapping.
fn memory(process: u32) -> Vec<Vec<u8>> {
    let maps = File::open(format!("/proc/{process}/maps")).expect("maps");
    let mut memory = File::open(format!("/proc/{process}/mem")).expect("mem");
    let address = |text: &str| u64::from_str_radix(text, 16).expect("address");
    let mut regions = Vec::new();
    for line in BufReader::new(maps).lines() {
        let line = line.expect("maps");
        let (range, rest) = line.split_once(' ').expect("range");
        let (start, end) = range.split_once('-').expect("range");
        if !rest.starts_with("rw") {
            continue;
        }
        let mut region = Vec::new();
        for page_start in (address(start)..address(end)).step_by(PAGE) {
            let mut page = [0; PAGE];
            memory.seek(SeekFrom::Start(page_start)).expect("seek");
            if memory.read_exact(&mut page).is_err() {
                page = [0; PAGE];
            }
            region.extend_from_slice(&page);
        }
        regions.push(region);
    }
    regions
}

/// The two ends of a secret; the rest may have been overwritten.
fn ends(secret: &[u8]) -> [&[u8]; 2] {
    [&secret[..PIECE], &secret[secret.len() - PIECE..]]
}

/// The pieces of the secrets that are in memory, in one pass.
fn pieces_in(memory: &[Vec<u8>], secrets: &Secrets) -> HashSet<Vec<u8>> {
    let mut starts = vec![false; 1 << 16];
    let start = |piece: &[u8]| usize::from(piece[0]) << 8 | usize::from(piece[1]);
    let mut wanted = HashSet::new();
    for piece in secrets.iter().flat_map(|(_, secret)| ends(secret)) {
        starts[start(piece)] = true;
        wanted.insert(piece);
    }
    memory
        .iter()
        .flat_map(|region| region.windows(PIECE))
        .filter(|window| starts[start(window)] && wanted.contains(window))
        .map(<[u8]>::to_vec)
        .collect()
}

/// The names of what was found after the lock.
fn search(path: &Path, scenario: &str, secrets: &Secrets) -> Vec<String> {
    let mut process = Command::new(std::env::current_exe().expect("program"))
        .args(["--locked-process".as_ref(), path.as_os_str()])
        .arg(scenario)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("process");
    let mut input = process.stdin.take().expect("stdin");
    input.write_all(PASSWORD).expect("process");
    let added = added_text(scenario);
    let length = u16::try_from(added.len()).expect("length");
    input.write_all(&length.to_le_bytes()).expect("process");
    input.write_all(added.as_bytes()).expect("process");
    let mut line = String::new();
    BufReader::new(process.stdout.take().expect("stdout"))
        .read_line(&mut line)
        .expect("process");
    assert_eq!(line, "locked\n");

    let mut secrets = secrets.clone();
    let saved = saved_path(path.to_str().expect("path"));
    if let Ok(file) = std::fs::read(&saved) {
        secrets.extend(file_secrets(&file));
        std::fs::remove_file(saved).expect("file");
    }
    let marker_name = "marker on the worker's stack";
    secrets.push((marker_name.into(), marker().to_vec()));
    let present = pieces_in(&memory(process.id()), &secrets);
    input.write_all(b"\n").expect("process");
    process.wait().expect("process");
    let mut found: Vec<String> = secrets
        .iter()
        .filter(|(_, secret)| ends(secret).iter().any(|end| present.contains(*end)))
        .map(|(name, _)| name.clone())
        .collect();
    assert_eq!(
        found.pop().as_deref(),
        Some(marker_name),
        "the search misses the stack of the worker"
    );
    found
}

/// Runs the scenarios on `database`; true when something was found.
fn search_with(kdf: &str, mut database: Database) -> bool {
    let mut secrets: Secrets = vec![
        ("password".into(), PASSWORD.to_vec()),
        ("password hash".into(), Sha256::digest(PASSWORD).to_vec()),
        (
            "composite key".into(),
            Sha256::digest(Sha256::digest(PASSWORD)).to_vec(),
        ),
    ];
    for (algorithm, text) in STORED {
        let settings =
            TotpSettings::new(text, algorithm, 6, 30, Encoder::Decimal).expect("settings");
        let name = format!("{algorithm:?} secret");
        accounts::add(&mut database, "Example", &name, &settings, NOW).expect("account");
        secrets.extend(totp_secrets(&name, text));
    }
    secrets.extend(totp_secrets("added secret", ADDED));
    let file = database.save().expect("file");
    secrets.extend(file_secrets(&file));

    let directory =
        std::env::temp_dir().join(format!("sailtoken-residue-{}-{kdf}", std::process::id()));
    std::fs::create_dir(&directory).expect("directory");
    let path = directory.join("residue.kdbx");
    std::fs::write(&path, &file).expect("file");
    let mut any = false;
    for scenario in SCENARIOS {
        let found = search(&path, scenario, &secrets);
        let result = if found.is_empty() { "ok  " } else { "FAIL" };
        println!("{result}  {kdf}, {scenario}");
        for leftover in &found {
            println!("      {kdf}, {scenario}: {leftover}");
        }
        any |= !found.is_empty();
    }
    std::fs::remove_dir_all(&directory).expect("directory");
    any
}

/// With both kinds of KDF at the same time.
fn search_all() -> bool {
    let aes_kdf = std::thread::spawn(|| {
        search_with(
            "AES-KDF",
            Database::open(AES_KDF_FILE, key()).expect("fixture"),
        )
    });
    let argon2 = Database::create(key(), "Residue", KdfLevel::Standard, NOW).expect("database");
    let found = search_with("Argon2", argon2);
    aes_kdf.join().expect("search") || found
}
