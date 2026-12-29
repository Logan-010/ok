let app_version = "ok 0.1.0.0"

let rec unlines lines =
  match lines with [] -> "" | h :: t -> h ^ "\n" ^ unlines t

let cli_help =
  unlines
    [
      app_version;
      "Secure XChaCha20Poly1305 encryption using Argon2id for key derivation.";
      "";
      "Usage: ok [OPTIONS]";
      "";
      "Options:";
      "  -i, --input PATH       Input file path";
      "  -o, --output PATH      Output file path";
      "  -f, --force            Overwrite the output file if it exists";
      "  -k, --key-file PATH    Key file path";
      "  -p, --password PASS    Password for encryption or decryption";
      "  -e, --encrypt          Encrypt the input file";
      "  -d, --decrypt          Decrypt the input file";
      "  -q, --quiet            Don't print progress bar";
      "  -v, --version          Show version information";
      "  -h, --help             Show this help message";
      "";
      "Examples:";
      "  ok -e -i plain.txt -o encrypted.bin";
      "  ok -d -i encrypted.bin -o plain.txt";
      "  ok -e -i plain.txt -o encrypted.bin -p mypassword";
      "  ok -d -i encrypted.bin -o plain.txt -p mypassword";
      "  ok -e -i plain.txt -o encrypted.bin -k secret.key";
      "  ok -d -i encrypted.bin -o plain.txt -k secret.key";
      "";
    ]

type cli = {
  input : string option;
  output : string option;
  force : bool;
  key_file : string option;
  password : string option;
  encrypt : bool;
  decrypt : bool;
  quiet : bool;
  version : bool;
  help : bool;
}

type pending = Input | Output | KeyFile | Password

let rec parse' (state : pending option * string list * cli) :
    (cli, string) result =
  let pending, args, cli = state in
  match (pending, args) with
  | Some Input, [] -> Error "missing input path"
  | Some Output, [] -> Error "missing output path"
  | Some KeyFile, [] -> Error "missing key file path"
  | Some Password, [] -> Error "missing password"
  | Some Input, h :: t -> parse' (None, t, { cli with input = Some h })
  | Some Output, h :: t -> parse' (None, t, { cli with output = Some h })
  | Some KeyFile, h :: t -> parse' (None, t, { cli with key_file = Some h })
  | Some Password, h :: t -> parse' (None, t, { cli with password = Some h })
  | None, [] -> Ok cli
  | None, h :: t -> (
      match h with
      | "--input" | "-i" -> parse' (Some Input, t, cli)
      | "--output" | "-o" -> parse' (Some Output, t, cli)
      | "--force" | "-f" -> parse' (None, t, { cli with force = true })
      | "--key-file" | "-k" -> parse' (Some KeyFile, t, cli)
      | "--password" | "-p" -> parse' (Some Password, t, cli)
      | "--encrypt" | "-e" -> parse' (None, t, { cli with encrypt = true })
      | "--decrypt" | "-d" -> parse' (None, t, { cli with decrypt = true })
      | "--quiet" | "-q" -> parse' (None, t, { cli with quiet = true })
      | "--version" | "-v" -> parse' (None, t, { cli with version = true })
      | "--help" | "-h" -> parse' (None, t, { cli with help = true })
      | argument -> (
          match List.of_seq (String.to_seq argument) with
          | '-' :: first :: second :: rest when first <> '-' ->
              let flags =
                List.map
                  (fun c -> "-" ^ String.make 1 c)
                  (first :: second :: rest)
              in
              parse' (None, flags @ t, cli)
          | _ -> Error ("unknown arg/flag " ^ argument)))

let parse args =
  match
    parse'
      ( None,
        args,
        {
          input = None;
          output = None;
          force = false;
          key_file = None;
          password = None;
          encrypt = false;
          decrypt = false;
          quiet = false;
          help = false;
          version = false;
        } )
  with
  | Error e -> Error e
  | Ok cli ->
      if cli.help || cli.version then Ok cli
      else if not (cli.encrypt || cli.decrypt) then
        Error "neither encrypt nor decrypt set. See --help for details."
      else if cli.encrypt && cli.decrypt then
        Error "both encrypt and decrypt set. See --help for details."
      else Ok cli
