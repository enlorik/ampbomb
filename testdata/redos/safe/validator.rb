def valid_token?(value)
  value =~ /^a{1,50}$/
end
