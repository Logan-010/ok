module Cipher = Mirage_crypto.Chacha20

type mode =
  | Encrypt
  | Decrypt

type pending =
  | Key
  | Input
  | Output

type cli = {
  input  : string option;
  output : string option;
  key    : string option;
  mode   : mode;
}
let help = "ok! - a simple cli tool for en/decryption.\nUSAGE:\n\tok -<FLAG(s)> <?ARG(s)>\nFLAGS:\n\te - encrypt\n\td - decrypt\n\ti - input path\n\to - output path\n\tk - key file"

let parse argv =
  let rec loop pending input output key mode = function
    | [] ->
        (match pending with
         | Some _ ->
             invalid_arg "Missing path"
         | None ->
             match mode with
             | None ->
               Out_channel.output_string stderr help;
               Out_channel.flush stderr;
               exit 0
             | Some mode ->
                 { input; output; key; mode })

    | arg :: rest ->
        match pending with
        | Some Key ->
            loop None input output (Some arg) mode rest

        | Some Input ->
            loop None (Some arg) output key mode rest

        | Some Output ->
            loop None input (Some arg) key mode rest

        | None ->
            if String.length arg > 1 && arg.[0] = '-' then
              let pending, mode =
                String.fold_left
                  (fun (pending, mode) c ->
                    match c with
                    | '-' -> (pending, mode)
                    | 'e' -> (pending, Some Encrypt)
                    | 'd' -> (pending, Some Decrypt)
                    | 'k' -> (Some Key, mode)
                    | 'i' -> (Some Input, mode)
                    | 'o' -> (Some Output, mode)
                    | 'h' -> (
                       Out_channel.output_string stderr help;
                       Out_channel.flush stderr;
                       exit 0
                      )
                    | c ->
                        invalid_arg
                          ("Unknown option: -" ^ String.make 1 c))
                  (None, mode)
                  arg
              in

              loop pending input output key mode rest
            else
              invalid_arg ("Unexpected argument: " ^ arg)
  in

  loop
    None
    None
    None
    None
    None
    (Array.to_list argv |> List.tl)

let create_nonce base counter last =
  if Int32.compare counter 0l < 0 ||
     Int32.compare counter 0x7fff_ffffl > 0
  then
    invalid_arg "LE31 counter must be in 0 .. 2^31-1";

  let n = Bytes.length base in
  let nonce = Bytes.create (n + 4) in

  Bytes.blit base 0 nonce 0 n;

  Bytes.set_uint8 nonce (n + 0)
    (Int32.to_int
       (Int32.logand counter 0xffl));

  Bytes.set_uint8 nonce (n + 1)
    (Int32.to_int
       (Int32.logand
          (Int32.shift_right_logical counter 8)
          0xffl));

  Bytes.set_uint8 nonce (n + 2)
    (Int32.to_int
       (Int32.logand
          (Int32.shift_right_logical counter 16)
          0xffl));

  Bytes.set_uint8 nonce (n + 3)
    ((Int32.to_int
        (Int32.logand
           (Int32.shift_right_logical counter 24)
           0x7fl))
     lor
     (if last then 0x80 else 0));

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
  let args = parse Sys.argv in 

  let password = match args.key with
    | Some p -> In_channel.input_all @@ In_channel.open_bin p
    | None -> match args.mode with
      | Encrypt -> read_password true
      | Decrypt -> read_password false in
  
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
      ) in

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
      ) in

  let read_chunk input size =
    let buf = Bytes.create size in

    let rec loop off =
      if off = size then
        off
      else
        match In_channel.input input buf off (size - off) with
        | 0 -> off
        | n -> loop (off + n)
    in

    let len = loop 0 in

    (buf, len)
  in

  match args.mode with
  | Encrypt ->
      let chunk_size = 2 * 1024 * 1024 in

      let rec encrypt counter (buf, len) =
        if len = 0 then ()
        else
          let next = read_chunk input chunk_size in
          let last = snd next = 0 in

          let nonce =
            Bytes.to_string
              (create_nonce nonce_base counter last)
          in

          let data, tag =
            Cipher.authenticate_encrypt_tag
              ~key:hash
              ~nonce
              (Bytes.sub_string buf 0 len)
          in

          Out_channel.output_string output data;
          Out_channel.output_string output tag;

          if not last then
            encrypt (Int32.succ counter) next
      in

      encrypt 0l (read_chunk input chunk_size);
      Out_channel.flush output

  | Decrypt ->
      let chunk_size = 2 * 1024 * 1024 in
      let tag_size = 16 in
      let record_size = chunk_size + tag_size in

      let rec decrypt counter (buf, len) =
        if len = 0 then ()
        else begin
          if len < tag_size then
            failwith "Corrupted file";

          let next = read_chunk input record_size in
          let last = snd next = 0 in
          let data_len = len - tag_size in

          let data =
            Bytes.sub_string buf 0 data_len
          in

          let tag =
            Bytes.sub_string buf data_len tag_size
          in

          let nonce =
            Bytes.to_string
              (create_nonce nonce_base counter last)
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

              if not last then
                decrypt (Int32.succ counter) next
        end
      in

      decrypt 0l (read_chunk input record_size);
      Out_channel.flush output
