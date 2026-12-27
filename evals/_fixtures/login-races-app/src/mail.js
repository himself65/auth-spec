export function sendLink(to, purpose, token) {
  const url = `${process.env.APP_URL}/${purpose}?token=${token}`;
  if (process.env.NODE_ENV === "production") throw new Error("connect the mail provider");
  console.log(`mail to ${to}: ${url}`);
}
