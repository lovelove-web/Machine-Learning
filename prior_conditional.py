# Data
sizes = ["thick", "thick", "thin", "thin", "thin", "thick", "thick", "thick"]
classes = ["pos", "pos", "pos", "pos", "neg", "neg", "neg", "neg"]

total = len(sizes)

# PRIOR PROBABILITIES 

P_thin = sizes.count("thin") / total
P_thick = sizes.count("thick") / total
P_pos = classes.count("pos") / total
P_neg = classes.count("neg") / total

print("Prior Probabilities:")
print("P(thin) =", P_thin)
print("P(thick) =", P_thick)
print("P(pos) =", P_pos)
print("P(neg) =", P_neg)


# CONDITIONAL PROBABILITIES 

# Count thin AND pos
thin_and_pos = 0
for i in range(total):
    if sizes[i] == "thin" and classes[i] == "pos":
        thin_and_pos += 1

P_thin_given_pos = thin_and_pos / classes.count("pos")

# Count thick AND pos
thick_and_pos = 0
for i in range(total):
    if sizes[i] == "thick" and classes[i] == "pos":
        thick_and_pos += 1

P_thick_given_pos = thick_and_pos / classes.count("pos")

# Count thin AND neg
thin_and_neg = 0
for i in range(total):
    if sizes[i] == "thin" and classes[i] == "neg":
        thin_and_neg += 1

P_thin_given_neg = thin_and_neg / classes.count("neg")

# Count thick AND neg
thick_and_neg = 0
for i in range(total):
    if sizes[i] == "thick" and classes[i] == "neg":
        thick_and_neg += 1

P_thick_given_neg = thick_and_neg / classes.count("neg")

print("\nConditional Probabilities:")
print("P(thin | pos) =", P_thin_given_pos)
print("P(thick | pos) =", P_thick_given_pos)
print("P(thin | neg) =", P_thin_given_neg)
print("P(thick | neg) =", P_thick_given_neg)
