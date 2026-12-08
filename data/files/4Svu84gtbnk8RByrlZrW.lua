
local secretLabel = "TOP_SECRET_HUB_STRING_999"
local function addValues(a, b, ...)
  local extra = select(1, ...) or 0
  return a + b + extra
end
print(secretLabel, addValues(10, 20, 5))
