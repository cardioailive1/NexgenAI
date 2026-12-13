export const SUPPORT = 'support@corverxis.com';
export const MSG_UNAVAILABLE = `We’re unable to process your request right now. Please try again later, or contact support: ${SUPPORT}`;
export const errBody = (type, message) => ({ error: { type, message } });
