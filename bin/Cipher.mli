val authenticate_encrypt :
  key:string -> nonce:string -> ?adata:string -> string -> string
val authenticate_decrypt :
  key:string -> nonce:string -> ?adata:string -> string -> string option
