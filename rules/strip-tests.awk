# Leaves out the rules' `tests:` blocks. They hold examples of attacks, which
# antivirus programs could mistake for the real thing, and only `leakky rules
# check` in a checkout uses them. For the copies in the program and installer.
/^  tests:$/ { skip = 1; next }
/^(  )?[^ ]/ { skip = 0 }
!skip || /^$/
