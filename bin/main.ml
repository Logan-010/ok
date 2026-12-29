let create_nonce base counter last =
  if Int32.compare counter 0l < 0 || Int32.compare counter 0x7fff_ffffl > 0 then
    invalid_arg "LE31 counter must be in 0 .. 2^31-1";

  let n = Bytes.length base in
  let nonce = Bytes.create (n + 4) in

  Bytes.blit base 0 nonce 0 n;

  Bytes.set_uint8 nonce (n + 0) (Int32.to_int (Int32.logand counter 0xffl));

  Bytes.set_uint8 nonce (n + 1)
    (Int32.to_int (Int32.logand (Int32.shift_right_logical counter 8) 0xffl));

  Bytes.set_uint8 nonce (n + 2)
    (Int32.to_int (Int32.logand (Int32.shift_right_logical counter 16) 0xffl));

  Bytes.set_uint8 nonce (n + 3)
    (Int32.to_int (Int32.logand (Int32.shift_right_logical counter 24) 0x7fl)
    lor if last then 0x80 else 0);

  Bytes.to_string nonce

let random_bytes len =
  let b = Bytes.create len in

  for i = 0 to len - 1 do
    Bytes.set b i (Char.chr (Random.int 256))
  done;

  b

let read_exact ic buf len =
  let rec loop filled =
    if filled = len then len
    else
      let n = In_channel.input ic buf filled (len - filled) in
      if n = 0 then filled
      else loop (filled + n)
  in
  loop 0

let read_password reprompt =
  let read_hidden prompt =
    Out_channel.output_string stderr prompt;
    flush stderr;

    let fd = Unix.descr_of_in_channel stdin in
    let old_attr = Unix.tcgetattr fd in
    let new_attr = { old_attr with Unix.c_echo = false } in

    Unix.tcsetattr fd Unix.TCSANOW new_attr;
    Fun.protect
      ~finally:(fun () ->
        Unix.tcsetattr fd Unix.TCSANOW old_attr;
        Out_channel.output_char stderr '\n';
        flush stderr)
      read_line
  in

  let password = read_hidden "Enter password: " in

  if reprompt then begin
    let confirmation = read_hidden "(Re)enter password: " in
    if password <> confirmation then failwith "Passwords do not match"
  end;

  password

let () =
  let args =
    match Cli.parse @@ List.drop 1 @@ Array.to_list Sys.argv with
    | Ok cli -> cli
    | Error e ->
        prerr_string e;
        exit 1
  in

  let password =
    match args.key_file with
    | Some p -> In_channel.input_all @@ In_channel.open_bin p
    | None -> (
        match args.password with
        | Some p -> p
        | None -> read_password @@ args.encrypt)
  in

  let input = match args.input with Some p -> open_in_bin p | None -> stdin in

  let output =
    match args.output with Some p -> open_out_bin p | None -> stdout
  in

  let salt =
    if args.encrypt then (
      let b = random_bytes 32 in
      Out_channel.output output b 0 32;
      b)
    else
      let b = Bytes.create 32 in
      ignore @@ In_channel.really_input input b 0 32;
      b
  in

  let hash =
    match
      Argon2.hash ~t_cost:2 ~m_cost:19456 ~parallelism:1 ~pwd:password
        ~salt:(Bytes.to_string salt) ~kind:Argon2.ID ~hash_len:32
        ~encoded_len:128 ~version:Argon2.VERSION_13
    with
    | Ok (h, _) -> h
    | Error e -> failwith @@ Argon2.ErrorCodes.message e
  in

  let nonce_base =
    if args.encrypt then (
      let b = random_bytes 20 in
      Out_channel.output output b 0 20;
      b)
    else
      let b = Bytes.create 20 in
      ignore @@ In_channel.really_input input b 0 20;
      b
  in

  let chunk_size = 2 * 1024 * 1024 in

  if args.encrypt then (
    let buf = Bytes.create chunk_size in

    let rec loop counter =
      let read = read_exact input buf chunk_size in
      let last = read != chunk_size in
      let nonce = create_nonce nonce_base counter last in

      let ciphertext =
        Cipher.authenticate_encrypt ~key:hash ~nonce
          (Bytes.sub_string buf 0 read)
      in

      Out_channel.output_string output ciphertext;

      if last then () else loop (Int32.add counter 1l)
    in

    loop 0l;

    Out_channel.flush output)
  else
    let buf = Bytes.create @@ (chunk_size + 16) in

    let rec loop counter =
      let read = read_exact input buf (chunk_size + 16) in
      let last = read != chunk_size + 16 in
      let nonce = create_nonce nonce_base counter last in

      let plaintext =
        match
          Cipher.authenticate_decrypt ~key:hash ~nonce
            (Bytes.sub_string buf 0 read)
        with
        | Some p -> p
        | None ->
            invalid_arg "Failed to decrypt, invalid password or corrupted data"
      in

      Out_channel.output_string output plaintext;

      if last then () else loop (Int32.add counter 1l)
    in

    loop 0l;

    Out_channel.flush output
