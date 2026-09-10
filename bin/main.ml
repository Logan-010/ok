module Cipher = Mirage_crypto.Chacha20

type mode = Help | Encrypt | Decrypt
type cli = {
  input: string option;
  output: string option;
  key: string option;
  mode: mode;
}

let args =
  let input_ref = ref None in
  let output_ref = ref None in
  let key_ref = ref None in
  let mode_ref = ref None in

  let set_mode mode =
    match !mode_ref with
    | None ->
        mode_ref := Some mode
    | Some m when m = mode ->
        ()
    | Some _ ->
        raise (Arg.Bad "only one of --encrypt or --decrypt may be specified")
  in

  let specs =
    [
      ("--input", Arg.String (fun s -> input_ref := Some s),
       "PATH Read input from PATH");
      ("-i", Arg.String (fun s -> input_ref := Some s),
       "PATH Alias for --input");

      ("--output", Arg.String (fun s -> output_ref := Some s),
       "PATH Write output to PATH");
      ("-o", Arg.String (fun s -> output_ref := Some s),
       "PATH Alias for --output");

      ("--key", Arg.String (fun s -> key_ref := Some s),
       "PATH Read password/key from PATH");
      ("-k", Arg.String (fun s -> key_ref := Some s),
       "PATH Alias for --key");

      ("--encrypt", Arg.Unit (fun () -> set_mode Encrypt),
       " Encrypt input");
      ("-e", Arg.Unit (fun () -> set_mode Encrypt),
       " Alias for --encrypt");

      ("--decrypt", Arg.Unit (fun () -> set_mode Decrypt),
       " Decrypt input");
      ("-d", Arg.Unit (fun () -> set_mode Decrypt),
       " Alias for --decrypt");
    ]
  in

  let usage = "Usage: ok (--encrypt | --decrypt) [options]" in

  let anon arg =
    raise (Arg.Bad ("unexpected positional argument: " ^ arg))
  in

  Arg.parse specs anon usage;

  let mode =
    match !mode_ref with
    | Some mode ->
        mode
    | None ->
        Arg.usage specs usage;
        exit 0
  in

  {
    input = !input_ref;
    output = !output_ref;
    key = !key_ref;
    mode;
  }

let create_nonce base counter last =
  if Int32.compare counter 0l < 0 ||
     Int32.compare counter 0x7fff_ffffl > 0
  then
    invalid_arg "LE31 counter must be in 0 .. 2^31-1";

  let n = Bytes.length base in
  let nonce = Bytes.create (n + 4) in

  Bytes.blit base 0 nonce 0 n;

  Bytes.set nonce (n + 0)
    (Char.chr
       (Int32.to_int
          (Int32.logand counter 0xffl)));

  Bytes.set nonce (n + 1)
    (Char.chr
       (Int32.to_int
          (Int32.logand
             (Int32.shift_right_logical counter 8)
             0xffl)));

  Bytes.set nonce (n + 2)
    (Char.chr
       (Int32.to_int
          (Int32.logand
             (Int32.shift_right_logical counter 16)
             0xffl)));

  let high =
    Int32.to_int
      (Int32.logand
         (Int32.shift_right_logical counter 24)
         0x7fl)
  in
  let high =
    if last then high lor 0x80 else high
  in

  Bytes.set nonce (n + 3) (Char.chr high);

  nonce

let random_bytes len =
  let b = Bytes.create len in
  
  for i = 0 to len - 1 do
    Bytes.set b i (Char.chr (Random.int 256))
  done;
  
  b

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
        flush stderr
      )
      read_line
  in

  let password = read_hidden "Enter password: " in

  if reprompt then begin
    let confirmation = read_hidden "(Re)enter password: " in
    if password <> confirmation then
      failwith "Passwords do not match"
  end;

  password

let () =
  let password = match args.key with
    | Some p -> In_channel.input_all @@ In_channel.open_bin p
    | None -> match args.mode with
      | Encrypt -> read_password true
      | Decrypt -> read_password false
      | _ -> invalid_arg "Unreachable" in  
  
  let input = match args.input with
    | Some p -> open_in_bin p
    | None -> stdin in
  
  let output = match args.output with
    | Some p -> open_out_bin p
    | None -> stdout in

  let salt = match args.mode with
    | Encrypt -> (
        let b = random_bytes 16 in
        Out_channel.output output b 0 16;
        b
      )
    | Decrypt -> (
        let b = Bytes.create 16 in
        ignore @@ In_channel.input input b 0 16;
        b
      )
    | _ -> invalid_arg "Unreachable" in

  let hash = match Argon2.hash
    ~t_cost:2
    ~m_cost:19456
    ~parallelism:1
    ~pwd:password
    ~salt:(Bytes.to_string salt)
    ~kind:Argon2.ID
    ~hash_len:32
    ~encoded_len:128
    ~version:Argon2.VERSION_13 with
      | Ok (h, _) -> Cipher.of_secret h
      | Error e -> failwith @@ Argon2.ErrorCodes.message e in

  let nonce_base = match args.mode with
    | Encrypt -> (
        let b = random_bytes 8 in
        Out_channel.output output b 0 8;
        b
      )
    | Decrypt -> (
        let b = Bytes.create 8 in
        ignore @@ In_channel.input input b 0 8;
        b
      )
    | _ -> invalid_arg "Unreachable" in

  let quit = ref false in
  let counter = ref 0l in
 
  match args.mode with
    | Encrypt -> (
      let buffer_length = 2 * 1024 * 1024 in
      let buf = Bytes.create buffer_length in

      while not !quit do
        let read = In_channel.input input buf 0 buffer_length in

        if read == 0 then
          quit := true;

        let nonce = Bytes.to_string @@ create_nonce nonce_base !counter @@ not !quit in

        let (data, tag) = Cipher.authenticate_encrypt_tag ~key:hash ~nonce:nonce @@ Bytes.to_string @@ Bytes.sub buf 0 read in

        Out_channel.output_string output data;
        Out_channel.output_string output tag;
        Out_channel.flush output;
    
        counter := Int32.add !counter 1l
      done
    )
    | Decrypt -> (
      let buffer_length = 2 * 1024 * 1024 in
      let tag_length = 16 in
      let record_length = buffer_length + tag_length in
      let buf = Bytes.create record_length in

      let rec fill offset =
        if offset = record_length then
          offset
        else
          let n =
            In_channel.input input buf offset (record_length - offset)
          in
          if n = 0 then
            offset
          else
            fill (offset + n)
      in

      while not !quit do
        let read = fill 0 in

        if read = 0 then
          failwith "truncated ciphertext";

        if read = record_length then begin
          (* A complete data record. *)
          let data =
            Bytes.sub_string buf 0 buffer_length
          in
          let tag =
            Bytes.sub_string buf buffer_length tag_length
          in
          let nonce =
            Bytes.to_string
              (create_nonce nonce_base !counter true)
          in

          match
            Cipher.authenticate_decrypt_tag
              ~key:hash
              ~nonce
              ~tag
              data
          with
          | None ->
              failwith "Incorrect password/corrupted file"
          | Some plaintext ->
              Out_channel.output_string output plaintext;
              counter := Int32.add !counter 1l
        end else begin
          if read < tag_length then
            failwith "truncated ciphertext";

          let payload_length = read - tag_length in
          let eof_tag =
            Bytes.sub_string buf payload_length tag_length
          in

          if payload_length > 0 then begin
            if payload_length < tag_length then
              failwith "truncated ciphertext";

            let data_length = payload_length - tag_length in
            let data =
              Bytes.sub_string buf 0 data_length
            in
            let tag =
              Bytes.sub_string buf data_length tag_length
            in
            let nonce =
              Bytes.to_string
                (create_nonce nonce_base !counter true)
            in

            match
              Cipher.authenticate_decrypt_tag
                ~key:hash
                ~nonce
                ~tag
                data
            with
            | None ->
                failwith "Incorrect password/corrupted file"
            | Some plaintext ->
                Out_channel.output_string output plaintext;
                counter := Int32.add !counter 1l
          end;

          let nonce =
            Bytes.to_string
              (create_nonce nonce_base !counter false)
          in

          match
            Cipher.authenticate_decrypt_tag
              ~key:hash
              ~nonce
              ~tag:eof_tag
              ""
          with
          | None ->
              failwith "Incorrect password/corrupted file"
          | Some plaintext ->
              if plaintext <> "" then
                failwith "invalid EOF record";
              quit := true
        end
      done;

      Out_channel.flush output
    )
   | Help -> invalid_arg "Unreachable"
