(lang dune 3.23)

(name ok)

(generate_opam_files true)

(source
 (github username/reponame))

(authors "Logan-010")

(maintainers "Logan-010")

(license MIT)

(package
 (name ok)
 (synopsis "K.I.S.S. CLI file encryption")
 (description "A simple program to en/decrypt files.")
 (depends ocaml mirage-crypto argon2))
