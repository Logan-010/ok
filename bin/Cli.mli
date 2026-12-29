val app_version : string
val cli_help : string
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
val parse : string list -> (cli, string) result
