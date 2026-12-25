def key(v):
    v = v.lstrip("v").split("+")[0]
    main, _, pre = v.partition("-")
    nums = [int(x) for x in main.split(".")]
    while len(nums) < 3:
        nums.append(0)
    if not pre:
        return (nums, 1, [])      # final release
    tail = [(0, int(x), "") if x.isdigit() else (1, 0, x) for x in pre.split(".")]
    return (nums, 0, tail)        # test release, final se purana

def newer(a, b):
    return key(a) > key(b)

# 6 tests: pehla version doosre se naya hai
assert newer("1.10.0", "1.9.3")
assert newer("2.0.0", "1.99.99")
assert newer("4.0.5", "4.0.0-rc.1")
assert newer("4.0.0", "4.0.0-rc.1")
assert newer("3.0.0-beta.10", "3.0.0-beta.9")
assert newer("v1.9.4", "1.9.3")
print("6 tests pass")