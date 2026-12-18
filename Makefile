.PHONY: package verify clean

package:
	python3 scripts/build_package.py --licensegen licensegen/pdglicensegen.py --out out

verify:
	python3 scripts/verify_deb.py "$$(ls out/PDGuardianCrack-*.deb | head -n1)"

clean:
	rm -rf out
